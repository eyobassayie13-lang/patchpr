// Shapes returned by the PatchPR API's /auth/github/* routes, re-validated before reaching the
// browser (only these fields, only well-formed values).

export interface Installation {
  id: string;
  account_login: string;
  account_type: string;
}

export interface GitHubRepository {
  full_name: string;
  default_branch: string;
  private: boolean;
}

const INSTALLATION_ID = /^[0-9]{1,20}$/;
const ACCOUNT_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const FULL_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
const INSTALL_URL = /^https:\/\/github\.com\/apps\/[A-Za-z0-9][A-Za-z0-9-]{0,99}\/installations\/new$/;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export function isInstallationId(value: unknown): value is string {
  return typeof value === "string" && INSTALLATION_ID.test(value);
}

export function toInstallations(data: unknown): { installations: Installation[]; installUrl: string | null } | null {
  if (!isObject(data) || !Array.isArray(data.installations)) return null;
  const installations = data.installations.filter(isObject).flatMap((item) =>
    isInstallationId(item.id) && typeof item.account_login === "string" && ACCOUNT_LOGIN.test(item.account_login)
      ? [{ id: item.id, account_login: item.account_login, account_type: item.account_type === "Organization" ? "Organization" : "User" }]
      : [],
  );
  const installUrl = typeof data.install_url === "string" && INSTALL_URL.test(data.install_url) ? data.install_url : null;
  return { installations, installUrl };
}

export function toRepositories(data: unknown): GitHubRepository[] | null {
  if (!isObject(data) || !Array.isArray(data.repositories)) return null;
  return data.repositories.filter(isObject).flatMap((item) =>
    typeof item.full_name === "string" && FULL_NAME.test(item.full_name)
      ? [
          {
            full_name: item.full_name,
            default_branch:
              typeof item.default_branch === "string" && item.default_branch.length <= 255 && item.default_branch
                ? item.default_branch
                : "main",
            private: item.private === true,
          },
        ]
      : [],
  );
}
