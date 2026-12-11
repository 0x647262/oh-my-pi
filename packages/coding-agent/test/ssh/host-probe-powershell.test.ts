import { afterEach, describe, expect, it, vi } from "bun:test";
import { ptree } from "@oh-my-pi/pi-utils";
import { ensureHostInfo, invalidateHostMetadata } from "../../src/ssh/connection-manager";

const HOST_NAME = "omp-probe-fixture";

/**
 * Stand in for the remote side of the probe sequence. `answers` decides which
 * PowerShell candidate prints the marker; every POSIX probe fails the way it does
 * on a Windows OpenSSH host whose `DefaultShell` is powershell.exe 5.1 (the `||`
 * in the OS probe is a ParserError, so nothing is printed).
 */
function fakeHost(opts: { powerShell?: "pwsh" | "powershell" }) {
	vi.spyOn(ptree, "exec").mockImplementation(async command => {
		const line = command.join(" ");
		const answer = (exitCode: number, stdout = "") => ({
			stdout,
			stderr: "",
			exitCode,
			ok: exitCode === 0,
		});
		if (line.includes("-EncodedCommand")) {
			// The marker rides inside the base64 script, so route on the candidate instead.
			const candidate = line.includes("pwsh -NoProfile") ? "pwsh" : "powershell";
			return candidate === opts.powerShell ? answer(0, "PI_POWERSHELL_OK|7") : answer(1);
		}
		return answer(1);
	});
}

async function probe() {
	return ensureHostInfo({ name: HOST_NAME, host: "10.0.0.9", username: "amy", multiplexing: false });
}

afterEach(async () => {
	vi.restoreAllMocks();
	await invalidateHostMetadata([HOST_NAME]);
});

describe("probeHostInfo on a PowerShell-only Windows host", () => {
	it("recovers the Windows driver when the POSIX probe cannot even run", async () => {
		fakeHost({ powerShell: "powershell" });
		const info = await probe();
		expect(info.os).toBe("windows");
		expect(info.shell).toBe("powershell");
		expect(info.transferShell).toBe("powershell");
	});

	it("prefers pwsh when the host offers it", async () => {
		fakeHost({ powerShell: "pwsh" });
		expect((await probe()).transferShell).toBe("pwsh");
	});

	it("leaves a host with no driver unclassified instead of guessing", async () => {
		fakeHost({});
		const info = await probe();
		expect(info.transferShell).toBeUndefined();
		expect(info.os).toBe("unknown");
	});
});
