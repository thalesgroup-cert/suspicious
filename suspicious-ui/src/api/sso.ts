import { api } from "@/api/client";

export async function getSsoStatus(): Promise<{ enabled: boolean }> {
  return (await api.get<{ enabled: boolean }>("/oidc/status/")).data;
}
