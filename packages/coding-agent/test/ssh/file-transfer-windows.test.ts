import { afterEach, describe, expect, it, vi } from "bun:test";
import type { SSHConnectionTarget } from "../../src/ssh/connection-manager";
import * as connectionManager from "../../src/ssh/connection-manager";
import {
	listRemoteDir,
	readRemoteFile,
	readRemoteFileForEdit,
	statRemotePath,
	updateRemoteFileIfUnchanged,
	writeRemoteFile,
} from "../../src/ssh/file-transfer";

describe("ssh file-transfer Windows driver", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	const target: SSHConnectionTarget = { name: "win", host: "win" };

	/** Everything after `-EncodedCommand `, decoded back from base64(UTF-16LE). */
	function scriptOf(command: string): string {
		const marker = "-EncodedCommand ";
		return Buffer.from(command.slice(command.indexOf(marker) + marker.length), "base64").toString("utf16le");
	}

	function setup(transferShell: "pwsh" | "powershell" = "pwsh") {
		vi.spyOn(connectionManager, "ensureConnection").mockResolvedValue(undefined);
		vi.spyOn(connectionManager, "ensureHostInfo").mockResolvedValue({
			version: 5,
			os: "windows",
			shell: "powershell",
			transferShell,
			compatEnabled: false,
		});
		return vi.spyOn(connectionManager, "buildRemoteCommand").mockRejectedValue(new Error("stop-before-spawn"));
	}

	it("drives every operation through -EncodedCommand with a native path", async () => {
		const build = setup();
		for (const op of [
			() => readRemoteFile(target, "/C:/Users/amy/a.txt", { maxBytes: 1024 }),
			() => readRemoteFileForEdit(target, "/C:/Users/amy/a.txt", { maxBytes: 1024 }),
			() => statRemotePath(target, "/C:/Users/amy/a.txt"),
			() => listRemoteDir(target, "/C:/Users/amy"),
			() => writeRemoteFile(target, "/C:/Users/amy/a.txt", new Uint8Array([1]), {}),
		]) {
			await expect(op()).rejects.toThrow(/stop-before-spawn/);
		}
		const commands = build.mock.calls.map(call => call[1] as string);
		expect(commands).toHaveLength(5);
		for (const command of commands) {
			expect(command.startsWith("pwsh -NoProfile -NonInteractive -EncodedCommand ")).toBe(true);
			const script = scriptOf(command);
			// `/C:/…` is handed to PowerShell as the native `C:/…`; no POSIX tool is invoked.
			expect(script).toContain("C:/Users/amy");
			expect(script).not.toContain("head -c");
			expect(script).not.toContain(" cat > ");
		}
		// Reserved statuses mirror the POSIX driver so the callers' mapping is reused.
		expect(scriptOf(commands[0]!)).toContain("exit 66");
		// The link refusal must be CALLED by the edit read, not merely defined in the prelude
		// (`exit 81` appears in `Refuse-Link`, which every script carries).
		expect(scriptOf(commands[1]!)).toContain("Refuse-Link $i");
		expect(scriptOf(commands[0]!)).not.toContain("Refuse-Link $i");
		expect(scriptOf(commands[4]!)).toContain("Commit $t $p");
	});

	it("refuses a command line that would exceed cmd.exe's limit", async () => {
		setup("powershell");
		const longPath = `/C:/${"a".repeat(900)}/file.txt`;
		await expect(writeRemoteFile(target, longPath, new Uint8Array([1]), {})).rejects.toThrow(/8191-char limit/);
	});

	it("quotes a path with a single quote as one PowerShell literal", async () => {
		const build = setup("powershell");
		await expect(readRemoteFile(target, "/C:/a'b.txt", { maxBytes: 8 })).rejects.toThrow(/stop-before-spawn/);
		const command = build.mock.calls[0]![1] as string;
		expect(command.startsWith("powershell -NoProfile -NonInteractive -EncodedCommand ")).toBe(true);
		expect(scriptOf(command)).toContain("$p='C:/a''b.txt'");
	});

	it("refuses UNC, device, and non-absolute paths without contacting the host", async () => {
		const build = setup();
		await expect(readRemoteFile(target, "//host/share/x", { maxBytes: 8 })).rejects.toThrow(/UNC and device/);
		await expect(statRemotePath(target, "C:/x")).rejects.toThrow(/not an absolute Windows path/);
		// `/C:` alone means "the current directory of drive C:", not its root.
		await expect(statRemotePath(target, "/C:")).rejects.toThrow(/not an absolute Windows path/);
		expect(build).not.toHaveBeenCalled();
	});

	it("refuses an alternate data stream instead of reading the base file", async () => {
		setup();
		await expect(statRemotePath(target, "/C:/a.txt:secret")).rejects.toThrow(/alternate data stream/);
		await expect(readRemoteFile(target, "/C:/a.txt:secret", { maxBytes: 8 })).rejects.toThrow(
			/alternate data stream/,
		);
	});

	it("requires a sha256 checksum for a guarded update", async () => {
		setup();
		await expect(updateRemoteFileIfUnchanged(target, "/C:/a.txt", new Uint8Array([1]), "123 4", {})).rejects.toThrow(
			/sha256:/,
		);
	});
});
