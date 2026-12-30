//! Android-only. The native prompt protects a random value, never a password,
//! recovery code or database key. No part of the value goes to the webview.
use super::*;

pub struct PendingBiometric {
    id: Uuid,
    verifier: Zeroizing<String>,
    previous: Option<Uuid>,
    key: Uuid,
    value: Zeroizing<String>,
}

impl PendingBiometric {
    pub fn key(&self) -> Uuid {
        self.key
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

fn digest(id: Uuid, key: Uuid, value: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"profile/android-unlock/v1")
        .chain_update(id.as_bytes())
        .chain_update(key.as_bytes())
        .chain_update(value.as_bytes())
        .finalize()
        .into()
}

impl ProfileRegistry {
    // The store is authoritative. The profile list only has a display hint.
    fn with_protected<T>(
        &self,
        id: Uuid,
        action: impl FnOnce(&Profile, &mut LockRecord) -> ProfileResult<T>,
    ) -> ProfileResult<T> {
        let data = self.data()?;
        let profile = data
            .profiles
            .iter()
            .find(|p| p.id == id && !self.is_deleting(id))
            .ok_or(ProfileError::NotFound)?;
        let mut record = self.read_lock(profile)?;
        if record.verifier.is_none() {
            return Err(ProfileError::Locked);
        }
        action(profile, &mut record)
    }

    pub fn android_binding(&self, id: Uuid) -> ProfileResult<Option<(Uuid, String)>> {
        self.with_protected(id, |_, record| {
            Ok(record
                .android_unlock
                .as_ref()
                .map(|item| (item.key, item.wrapped.clone())))
        })
    }

    // Authenticate before asking the user to enrol. Never hold the registry
    // mutex while Android is showing its biometric prompt.
    pub fn prepare_biometric(&self, id: Uuid, password: &str) -> ProfileResult<PendingBiometric> {
        self.with_protected(id, |profile, record| {
            self.verify_record_inner(profile, record, Some(password), false)?;
            let mut bytes = Zeroizing::new([0u8; 32]);
            UnwrapErr(SysRng).fill_bytes(&mut bytes[..]);
            Ok(PendingBiometric {
                id,
                verifier: Zeroizing::new(record.verifier.clone().ok_or(ProfileError::Locked)?),
                previous: record.android_unlock.as_ref().map(|b| b.key),
                key: Uuid::new_v4(),
                value: Zeroizing::new(hex::encode(&bytes[..])),
            })
        })
    }

    pub fn save_biometric(
        &self,
        pending: PendingBiometric,
        wrapped: String,
    ) -> ProfileResult<Option<Uuid>> {
        // A versioned AES-GCM payload includes the IV and authentication tag.
        if wrapped.is_empty() || wrapped.len() > 256 {
            return Err(ProfileError::Invalid("Invalid biometric response.".into()));
        }
        self.with_protected(pending.id, |profile, record| {
            record.check_cooldown()?;
            if record.verifier.as_ref() != Some(&pending.verifier)
                || record.android_unlock.as_ref().map(|b| b.key) != pending.previous
            {
                return Err(ProfileError::Stale);
            }
            record.android_unlock = Some(AndroidBinding {
                key: pending.key,
                wrapped,
                digest: digest(pending.id, pending.key, &pending.value),
            });
            self.write_lock(profile, record)?;
            Ok(pending.previous)
        })
    }

    pub fn remove_biometric(&self, id: Uuid, password: &str) -> ProfileResult<Option<Uuid>> {
        self.with_protected(id, |profile, record| {
            self.verify_record_inner(profile, record, Some(password), false)?;
            let old = record.android_unlock.take();
            self.write_lock(profile, record)?;
            Ok(old.map(|b| b.key))
        })
    }

    pub fn verify_biometric(&self, id: Uuid, key: Uuid, value: &str) -> ProfileResult<()> {
        self.with_protected(id, |_, record| {
            record.check_cooldown()?;
            let saved = record.android_unlock.as_ref().ok_or(ProfileError::Locked)?;
            if key != saved.key
                || value.len() != 64
                || !bool::from(saved.digest.ct_eq(&digest(id, key, value)))
            {
                return Err(ProfileError::Locked);
            }
            Ok(())
        })
    }
}
