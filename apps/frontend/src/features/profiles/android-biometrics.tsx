import { isWeb } from "@/adapters";
import { usePlatform } from "@/hooks/use-platform";
import { Button } from "@wealthfolio/ui";
import { FingerprintPattern } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { profileCommand } from "./api";

export type BiometricAction = "enable" | "disable" | "unlock";

interface Status {
  available: boolean;
  enrolled: boolean;
  ready: boolean;
}

function useAndroidBiometrics(profileId: string, busy: boolean) {
  const { isAndroid, isTauri } = usePlatform();
  const android = !isWeb && isAndroid && isTauri;
  const [status, setStatus] = useState<(Status & { id: string }) | null>(null);
  useEffect(() => {
    if (!android || busy) return;
    let revision = 0;
    const refresh = () => {
      const request = ++revision;
      if (document.hidden) return;
      void profileCommand<Status>("android_biometric_status", { profileId })
        .then((result) => {
          if (revision === request) setStatus({ ...result, id: profileId });
        })
        .catch(() => {
          if (revision === request) setStatus(null);
        });
    };
    refresh();
    document.addEventListener("visibilitychange", refresh);
    return () => {
      revision += 1;
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [android, profileId, busy]);
  return android && status?.id === profileId ? status : null;
}

export function AndroidBiometrics({
  profileId,
  busy,
  hasPassword,
  onAction,
}: {
  profileId: string;
  busy: boolean;
  hasPassword: boolean;
  onAction: (action: BiometricAction) => void;
}) {
  const { t } = useTranslation("common", { useSuspense: false });
  const status = useAndroidBiometrics(profileId, busy);
  if (!status || (!status.available && !status.enrolled)) return null;
  return (
    <div className="space-y-2">
      {status.ready && (
        <Button
          type="button"
          variant="outline"
          className="w-full"
          disabled={busy}
          onClick={() => onAction("unlock")}
        >
          <FingerprintPattern aria-hidden="true" />
          {t("profiles.biometricUnlock")}
        </Button>
      )}
      {!status.ready && status.available && (
        <>
          <p id="biometric-info" className="text-muted-foreground text-sm leading-relaxed">
            {t("profiles.biometricHelp")}
          </p>
          <Button
            type="button"
            variant="outline"
            className="w-full"
            aria-describedby="biometric-info"
            disabled={busy || !hasPassword}
            onClick={() => onAction("enable")}
          >
            <FingerprintPattern aria-hidden="true" />
            {t("profiles.biometricEnable")}
          </Button>
        </>
      )}
      {status.enrolled && !status.ready && (
        <p className="text-muted-foreground text-sm">{t("profiles.biometricUnavailable")}</p>
      )}
      {status.enrolled && hasPassword && (
        <Button type="button" variant="link" disabled={busy} onClick={() => onAction("disable")}>
          {t("profiles.biometricDisable")}
        </Button>
      )}
    </div>
  );
}
