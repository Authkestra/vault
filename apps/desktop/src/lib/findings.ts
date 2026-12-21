import type { FindingCategory, Severity } from "../types";

export const SEVERITY_ORDER: Severity[] = ["high", "medium", "low"];

export const SEVERITY_LABELS: Record<Severity, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const SEVERITY_BADGE_CLASSES: Record<Severity, string> = {
  high: "border-red-500/35 bg-red-500/12 text-red-300",
  medium: "border-amber-500/35 bg-amber-500/12 text-amber-300",
  low: "border-sky-500/35 bg-sky-500/12 text-sky-300",
};

export const SEVERITY_DOT_CLASSES: Record<Severity, string> = {
  high: "bg-red-500",
  medium: "bg-amber-400",
  low: "bg-sky-400",
};

export const CATEGORY_LABELS: Record<FindingCategory, string> = {
  exposed_env_file: "Exposed env file",
  hardcoded_secret: "Hardcoded secret",
  agent_config_token: "Agent config token",
  private_key_file: "Private key file",
  cloud_credential: "Cloud credential",
};

export const CATEGORY_SHORT_LABELS: Record<FindingCategory, string> = {
  exposed_env_file: "Exposed env",
  hardcoded_secret: "Hardcoded secret",
  agent_config_token: "Agent token",
  private_key_file: "Private key",
  cloud_credential: "Cloud cred",
};
