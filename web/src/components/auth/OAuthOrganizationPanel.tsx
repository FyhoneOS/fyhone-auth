import * as React from "react";
import i18next from "i18next";
import {Button} from "@/components/ui/button";
import {Input} from "@/components/ui/input";
import {Label} from "@/components/ui/label";
import {Tabs, TabsList, TabsTrigger} from "@/components/ui/tabs";
import * as InvitationBackend from "@/backend/InvitationBackend";
import * as Setting from "@/lib/setting";

interface OAuthOrganizationPanelProps {
  application: any;
  organizations?: any[];
  signup?: boolean;
  loading?: boolean;
  onSelectOrganization: (organization: string) => void;
  onSignup: (payload: {createOrganization: boolean; organizationDisplayName: string; invitationCode: string}) => void;
}

export function OAuthOrganizationPanel({
  application,
  organizations = [],
  signup = false,
  loading = false,
  onSelectOrganization,
  onSignup,
}: OAuthOrganizationPanelProps) {
  const canCreate = Setting.applicationRequiresSignupOrganizationChoice(application) && !application?.disableSelfSignup;
  const [mode, setMode] = React.useState<"create" | "join">(canCreate ? "create" : "join");
  const [displayName, setDisplayName] = React.useState("");
  const [invitationCode, setInvitationCode] = React.useState("");
  const [invitation, setInvitation] = React.useState<any>(undefined);

  const lookupInvitation = (code: string) => {
    const value = code.trim();
    if (!application || value === "") {
      return;
    }
    InvitationBackend.getInvitationCodeInfo(value, Setting.getApplicationName(application)).then((res: any) => {
      if (res.status === "error") {
        setInvitation(undefined);
        Setting.showMessage("error", res.msg);
        return;
      }
      setInvitation(res.data);
    });
  };

  if (!signup) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-muted-foreground">{i18next.t("login:Choose an organization to sign in")}</p>
        <div className="space-y-2">
          {organizations.map((organization: any) => (
            <Button
              key={organization.name}
              type="button"
              variant="outline"
              className="h-12 w-full justify-start gap-3"
              disabled={loading}
              onClick={() => onSelectOrganization(organization.name)}
            >
              {organization.logo ? <img src={organization.logo} alt="" className="h-6 w-6 rounded object-contain" /> : null}
              <span className="truncate">{organization.displayName || organization.name}</span>
            </Button>
          ))}
        </div>
      </div>
    );
  }

  const submitSignup = () => {
    if (mode === "create") {
      if (displayName.trim() === "") {
        Setting.showMessage("error", i18next.t("signup:Please input the enterprise name!"));
        return;
      }
      onSignup({createOrganization: true, organizationDisplayName: displayName.trim(), invitationCode: ""});
      return;
    }
    if (invitationCode.trim() === "") {
      Setting.showMessage("error", i18next.t("signup:Please input your invitation code!"));
      return;
    }
    onSignup({createOrganization: false, organizationDisplayName: "", invitationCode: invitationCode.trim()});
  };

  return (
    <div className="space-y-4">
      {canCreate ? (
        <Tabs value={mode} onValueChange={(value) => setMode(value as "create" | "join")}>
          <TabsList className="grid w-full grid-cols-2">
            <TabsTrigger value="create">{i18next.t("signup:Create enterprise")}</TabsTrigger>
            <TabsTrigger value="join">{i18next.t("signup:Join enterprise")}</TabsTrigger>
          </TabsList>
        </Tabs>
      ) : null}
      {mode === "create" && canCreate ? (
        <div className="space-y-2">
          <Label htmlFor="oauthOrganizationDisplayName">{i18next.t("signup:Enterprise name")}</Label>
          <Input
            id="oauthOrganizationDisplayName"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder={i18next.t("signup:Please input the enterprise name!")}
          />
        </div>
      ) : (
        <div className="space-y-2">
          <Label htmlFor="oauthInvitationCode">{i18next.t("application:Invitation code")}</Label>
          <Input
            id="oauthInvitationCode"
            value={invitationCode}
            onChange={(e) => {
              setInvitationCode(e.target.value);
              setInvitation(undefined);
            }}
            onBlur={(e) => lookupInvitation(e.target.value)}
            placeholder={i18next.t("signup:Please input your invitation code!")}
          />
          {invitation?.owner ? (
            <p className="text-xs text-muted-foreground">{invitation.displayName || invitation.owner}</p>
          ) : null}
        </div>
      )}
      <Button className="w-full" loading={loading} onClick={submitSignup}>
        {i18next.t("account:Sign Up")}
      </Button>
    </div>
  );
}

export function readOAuthSignupIntent() {
  try {
    return JSON.parse(sessionStorage.getItem("oauthSignupIntent") || "{}");
  } catch {
    return {};
  }
}

export function writeOAuthSignupIntent(intent: Record<string, any>) {
  sessionStorage.setItem("oauthSignupIntent", JSON.stringify(intent));
}

export function clearOAuthSignupIntent() {
  sessionStorage.removeItem("oauthSignupIntent");
}
