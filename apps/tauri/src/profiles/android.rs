//! Native bridge only. Renderer requests never supply an alias, payload or
//! success flag and never receive the device-held value or encrypted blob.
use super::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use wealthfolio_core::profiles::ProfileResult;

struct Bridge(PluginHandle<tauri::Wry>);
const UNAVAILABLE: &str = "Biometric unlock unavailable.";

pub fn plugin() -> TauriPlugin<tauri::Wry> {
    Builder::new("profile-biometrics")
        .setup(|app, api| {
            if let Ok(handle) =
                api.register_android_plugin("com.teymz.wealthfolio", "ProfileBiometricsPlugin")
            {
                app.manage(Bridge(handle));
            } else {
                // Keep password login available if the native bridge cannot load.
                log::warn!("Android profile biometrics unavailable");
            }
            Ok(())
        })
        .invoke_handler(|invoke| {
            // Block automatic forwarding of plugin calls from the webview.
            invoke.resolver.reject(UNAVAILABLE);
            true
        })
        .build()
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Enable,
    Disable,
    Unlock,
}

#[derive(Deserialize)]
struct Availability {
    available: bool,
    ready: bool,
}

#[derive(Serialize)]
pub struct Status {
    available: bool,
    enrolled: bool,
    ready: bool,
}

#[derive(Deserialize)]
struct Response {
    value: String,
}

async fn native<T: DeserializeOwned>(
    app: &AppHandle,
    command: &'static str,
    args: Value,
) -> Result<T, String> {
    let bridge = app.try_state::<Bridge>().ok_or(UNAVAILABLE)?;
    tokio::time::timeout(
        std::time::Duration::from_secs(70),
        bridge.0.run_mobile_plugin_async(command, args),
    )
    .await
    .map_err(|_| UNAVAILABLE)?
    .map_err(|_| UNAVAILABLE.to_string())
}

async fn blocking<T: Send + 'static>(
    op: impl FnOnce() -> ProfileResult<T> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(op)
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(|error| error.to_string())
}

pub(super) async fn binding(registry: Arc<ProfileRegistry>, id: Uuid) -> Option<Uuid> {
    blocking(move || registry.android_binding(id))
        .await
        .ok()
        .flatten()
        .map(|(key, _)| key)
}

pub(super) async fn forget(app: &AppHandle, key: Option<Uuid>) {
    if let Some(key) = key {
        // A deleted or replaced record already makes the old key inert.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            native::<()>(app, "forget", json!({ "key": key })),
        )
        .await;
    }
}

#[tauri::command]
pub async fn android_biometric_status(
    handle: AppHandle,
    state: tauri::State<'_, NativeProfiles>,
    profile_id: Uuid,
) -> Result<Status, String> {
    let registry = state.registry.clone();
    let binding = blocking(move || registry.android_binding(profile_id)).await?;
    let args = match &binding {
        Some((key, wrapped)) => json!({ "key": key, "wrapped": wrapped }),
        None => json!({}),
    };
    let device: Availability = native(&handle, "status", args).await?;
    Ok(Status {
        enrolled: binding.is_some(),
        available: device.available,
        ready: binding.is_some() && device.available && device.ready,
    })
}

#[tauri::command]
pub async fn unlock_android_profile(
    handle: AppHandle,
    state: tauri::State<'_, NativeProfiles>,
    profile_id: Uuid,
    action: Action,
    proof: Option<String>,
) -> Result<ProfileSession, String> {
    state
        .unlock_with(&handle, profile_id, UnlockMethod::Android(action, proof))
        .await
}

pub(super) async fn authenticate(
    state: &NativeProfiles,
    app: &AppHandle,
    id: Uuid,
    epoch: u64,
    action: Action,
    proof: Option<String>,
) -> Result<(), String> {
    let current = || {
        if epoch != state.lock_epoch.load(Ordering::SeqCst) {
            Err(ProfileError::Locked.to_string())
        } else {
            Ok(())
        }
    };
    current()?;
    let registry = state.registry.clone();
    let password = proof.map(Zeroizing::new);
    match action {
        Action::Unlock => {
            let (key, wrapped) = blocking(move || registry.android_binding(id))
                .await?
                .ok_or(UNAVAILABLE)?;
            let response: Response =
                native(app, "open", json!({ "key": key, "wrapped": wrapped })).await?;
            let value = Zeroizing::new(response.value);
            current()?;
            let registry = state.registry.clone();
            blocking(move || registry.verify_biometric(id, key, &value)).await?;
        }
        Action::Enable => {
            let password = password.ok_or(UNAVAILABLE)?;
            let pending = blocking(move || registry.prepare_biometric(id, &password)).await?;
            current()?;
            let key = pending.key();
            let result = async {
                let response: Response = native(
                    app,
                    "enrol",
                    json!({ "key": key, "value": pending.value() }),
                )
                .await?;
                current()?;
                let registry = state.registry.clone();
                blocking(move || registry.save_biometric(pending, response.value)).await
            }
            .await;
            match result {
                Ok(old) => forget(app, old).await,
                Err(error) => {
                    forget(app, Some(key)).await;
                    return Err(error);
                }
            }
        }
        Action::Disable => {
            let password = password.ok_or(UNAVAILABLE)?;
            let old = blocking(move || registry.remove_biometric(id, &password)).await?;
            forget(app, old).await;
        }
    }
    current()
}
