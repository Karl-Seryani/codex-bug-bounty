import { execFileSync, spawnSync } from "node:child_process";
import type { CachedToken, TokenCache } from "@caido/sdk-client";

const service = "com.openai.codex.caido-mode";
const legacyAccount = "oauth-session";
const accountPrefix = "oauth-session-chunk";
const metadataAccount = "oauth-session-meta";
const security = "/usr/bin/security";
const chunkSize = 96;
const maximumChunks = 32;

function readPassword(account: string): string | undefined {
  try {
    return execFileSync(security, [
      "find-generic-password", "-a", account, "-s", service, "-w",
    ], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trimEnd();
  } catch {
    return undefined;
  }
}

function writePassword(account: string, label: string, value: string): void {
  const result = spawnSync(security, [
    "add-generic-password", "-U", "-a", account, "-s", service,
    "-l", label, "-w",
  ], {
    encoding: "utf8",
    input: `${value}\n${value}\n`,
    stdio: ["pipe", "ignore", "ignore"],
  });
  if (result.status !== 0) throw new Error("Unable to store Caido session in macOS Keychain");
}

function deletePassword(account: string): void {
  spawnSync(security, [
    "delete-generic-password", "-a", account, "-s", service,
  ], { stdio: "ignore" });
}

function chunkAccount(index: number): string {
  return `${accountPrefix}-${index.toString().padStart(2, "0")}`;
}

function storedChunkCount(): number {
  const metadata = readPassword(metadataAccount);
  const match = metadata?.match(/^v1:(\d+)$/);
  const count = match ? Number(match[1]) : 0;
  return Number.isInteger(count) && count > 0 && count <= maximumChunks ? count : 0;
}

export class KeychainTokenCache implements TokenCache {
  async load(): Promise<CachedToken | undefined> {
    try {
      const count = storedChunkCount();
      if (count === 0) return undefined;
      const encoded = Array.from({ length: count }, (_, index) => {
        const chunk = readPassword(chunkAccount(index));
        if (chunk === undefined) throw new Error("Incomplete Keychain session");
        return chunk;
      }).join("");
      const token = JSON.parse(Buffer.from(encoded, "base64").toString("utf8")) as CachedToken;
      return token?.accessToken ? token : undefined;
    } catch {
      return undefined;
    }
  }

  async save(token: CachedToken): Promise<void> {
    await this.clear();
    const encoded = Buffer.from(JSON.stringify(token), "utf8").toString("base64");
    const chunks = encoded.match(new RegExp(`.{1,${chunkSize}}`, "g")) ?? [];
    if (chunks.length === 0 || chunks.length > maximumChunks) {
      throw new Error("Caido session exceeds the supported Keychain size");
    }
    try {
      chunks.forEach((chunk, index) => {
        writePassword(chunkAccount(index), `Codex Caido OAuth Session ${index + 1}/${chunks.length}`, chunk);
      });
      writePassword(metadataAccount, "Codex Caido OAuth Session Metadata", `v1:${chunks.length}`);
    } catch (error) {
      chunks.forEach((_, index) => deletePassword(chunkAccount(index)));
      deletePassword(metadataAccount);
      throw error;
    }
  }

  async clear(): Promise<void> {
    const count = storedChunkCount();
    Array.from({ length: count }, (_, index) => deletePassword(chunkAccount(index)));
    deletePassword(metadataAccount);
    deletePassword(legacyAccount);
  }
}

export async function hasCachedSession(): Promise<boolean> {
  return Boolean((await new KeychainTokenCache().load())?.accessToken);
}
