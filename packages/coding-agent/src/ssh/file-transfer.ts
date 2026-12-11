/**
 * Byte-preserving remote file I/O over the shared SSH ControlMaster connection.
 *
 * Unlike `executeSSH` (which truncates/sanitizes through an OutputSink) and
 * `runSshCaptureSync` (which `.trim()`s output), these helpers move raw bytes so
 * `ssh://` reads/writes round-trip exactly — leading/trailing whitespace, tabs,
 * and final newlines are preserved.
 */
import { type ShellFsDirEntry, ShellFsFileType } from "@oh-my-pi/pi-natives";
import { ConcatSink, ptree } from "@oh-my-pi/pi-utils";
import { buildRemoteCommand, ensureConnection, ensureHostInfo, type SSHConnectionTarget } from "./connection-manager";
import { quotePosixArgument } from "../utils/shell-quote";
import { wrapInPosixShell } from "./utils";

/** Per-operation timeout for remote transfers (matches the ssh tool's grep window). */
const DEFAULT_TIMEOUT_MS = 30_000;

/** Successful HOME lookups, separated by the full host/account connection identity. */
const remoteHomes = new Map<string, string>();

/** Refuse rather than silently truncate a directory's searchable scope. */
const DIRECTORY_MAX_BYTES = 1024 * 1024;
const REMOTE_FILE_TYPES = new Set<string>(Object.values(ShellFsFileType));

/**
 * How transfer snippets run on a host: a verified POSIX shell, or PowerShell on
 * a Windows host (which has no `head`/`cat`/`mv`/`test` to drive).
 */
type TransferChannel =
	| { kind: "posix"; shell: "sh" | "bash" | "zsh" }
	| { kind: "windows"; exe: "powershell" | "pwsh" };

/**
 * Ensure the ControlMaster connection and resolve the driver for transfer snippets.
 *
 * POSIX hosts use the `sh`/`bash`/`zsh` that `probeHostInfo` verified can
 * round-trip a capability marker (#3719); the caller wraps its snippet in
 * `<shell> -c '…'` because OpenSSH otherwise hands the command to the login
 * shell, which on fish/csh/tcsh can't parse our `if [ … ]; then …` constructs.
 *
 * Windows hosts use PowerShell, stored as `transferShell: "powershell" | "pwsh"`
 * by the same probe. Nothing is wrapped there: the snippet IS the script, and it
 * travels as `-EncodedCommand`, so neither `cmd.exe` nor the login shell parses it.
 */
async function resolveTransferChannel(target: SSHConnectionTarget): Promise<TransferChannel> {
	await ensureConnection(target);
	const info = await ensureHostInfo(target);
	if (info.transferShell === "powershell" || info.transferShell === "pwsh") {
		return { kind: "windows", exe: info.transferShell };
	}
	if (!info.transferShell) {
		throw new Error(
			info.os === "windows"
				? `ssh://: ${target.name} is a Windows host with no transfer driver — neither PowerShell (powershell/pwsh) nor a POSIX shell (bash/sh) answered a capability probe; use \`bash\` with a remote SSH command for this host`
				: `ssh://: ${target.name} has no verified POSIX shell for ssh:// read/write — none of sh/bash/zsh round-tripped a capability probe (use \`bash\` with a remote SSH command for this host)`,
		);
	}
	if (info.os === "windows") {
		// A POSIX transfer shell on a Windows host still receives `/C:/…`, which
		// git-bash/MSYS does not resolve — refuse instead of failing with ENOENT.
		throw new Error(
			`ssh://: ${target.name} is a Windows host whose only verified shell is ${info.transferShell}; ssh:// needs PowerShell (powershell/pwsh) there — use \`bash\` with a remote SSH command for this host`,
		);
	}
	return { kind: "posix", shell: info.transferShell };
}

export interface RemoteFileReadOptions {
	/** Maximum bytes to materialize; the helper fetches one extra byte to detect truncation. */
	maxBytes: number;
	signal?: AbortSignal;
	timeoutMs?: number;
}

export interface RemoteFileReadResult {
	/** Raw file bytes, capped at `maxBytes`. */
	bytes: Uint8Array;
	/** True when the remote file was larger than `maxBytes` (`bytes` is the prefix). */
	truncated: boolean;
	/**
	 * Channel-specific content digest for a later {@link updateRemoteFileIfUnchanged},
	 * when the channel cannot answer to the POSIX `cksum` the edit mirror computes
	 * locally. Windows hosts compare SHA-256 (`sha256:<UPPERHEX>`).
	 */
	checksum?: string;
}

export interface RemoteFileWriteOptions {
	signal?: AbortSignal;
	timeoutMs?: number;
}

/**
 * Identity of the host account `target` connects to: the one key the HOME cache
 * and `ssh://` edit mirrors share. The alias name is a label, not part of the
 * identity, and the host is compared without case (DNS names are, and OpenSSH
 * lowercases the destination before matching `Host` patterns), so `ssh://Prod`
 * and `ssh://prod` share one key. The account name stays case-sensitive.
 */
export function sshTargetKey(target: SSHConnectionTarget): string {
	return JSON.stringify([target.host.toLowerCase(), target.username, target.port, target.keyPath]);
}

/**
 * Spawn `remoteCommand` on `target` over ssh, piping `stdin` when given, bounded by the caller's signal
 * and timeout (default {@link DEFAULT_TIMEOUT_MS}).
 */
async function spawnSshCommand(
	target: SSHConnectionTarget,
	remoteCommand: string,
	opts: { signal?: AbortSignal; timeoutMs?: number },
	stdin?: Uint8Array,
): Promise<ptree.ChildProcess> {
	const args = await buildRemoteCommand(target, remoteCommand, stdin ? { allowStdin: true } : undefined);
	return ptree.spawn(["ssh", ...args], {
		...(stdin ? { stdin } : {}),
		signal: ptree.combineSignals(opts.signal, opts.timeoutMs ?? DEFAULT_TIMEOUT_MS),
	});
}

/** Resolve the remote account's HOME without shell-expanding any caller-supplied path. */
export async function remoteHomeDirectory(
	target: SSHConnectionTarget,
	opts: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<string> {
	opts.signal?.throwIfAborted();
	const key = sshTargetKey(target);
	const cached = remoteHomes.get(key);
	if (cached !== undefined) return cached;
	const channel = await resolveTransferChannel(target);
	let home: string;
	if (channel.kind === "windows") {
		home = await windowsRemoteHome(target, channel, opts);
	} else {
		using child = await spawnSshCommand(target, wrapInPosixShell(channel.shell, `printf '%s' "$HOME"`), opts);
		home = new TextDecoder("utf-8", { fatal: true }).decode(await child.bytes());
		await child.exitedCleanly;
	}
	if (!home.startsWith("/") || home.includes("\0")) {
		throw new Error(`ssh://: ${target.name} did not return an absolute remote HOME`);
	}
	remoteHomes.set(key, home);
	return home;
}

/** The cached HOME of `target`'s account, without contacting the host; `undefined` before the first lookup. */
export function peekRemoteHomeDirectory(target: SSHConnectionTarget): string | undefined {
	return remoteHomes.get(sshTargetKey(target));
}

/** Remote exit status `readRemoteFile` reserves for "nothing at the path" (sysexits `EX_NOINPUT`). */
const REMOTE_MISSING_EXIT = 66;
/** Edit transfers: the file's checksum no longer matches the fetched bytes (sysexits `EX_DATAERR`). */
const REMOTE_CHANGED_EXIT = 65;
/** Edit transfers: the path is a symbolic link; stdout carries its target (80s: no sysexits meaning). */
const REMOTE_SYMLINK_EXIT = 81;
/** Edit transfers: the path is a directory. */
const REMOTE_DIRECTORY_EXIT = 82;
/** Edit transfers: the path is a special file (FIFO, socket, device). */
const REMOTE_SPECIAL_EXIT = 83;

/** Why an edit transfer refused its path. `linkTarget` is set for `symlink` when the host reported it. */
export class RemoteEditPathError extends Error {
	constructor(
		readonly kind: "missing" | "symlink" | "directory" | "special",
		readonly linkTarget?: string,
	) {
		super(`remote edit refused: ${kind}`);
		this.name = "RemoteEditPathError";
	}
}

/** A guarded update found the file's checksum no longer matches the expected one; nothing was written. */
export class RemoteFileChangedError extends Error {
	constructor(readonly remotePath: string) {
		super(`${remotePath} changed on the remote host; nothing was written`);
		this.name = "RemoteFileChangedError";
	}
}

/**
 * Shell prelude for edit transfers on `$p`: exit with a reserved status unless
 * it names an existing regular file that is not a symbolic link (a link prints
 * its target first).
 */
const EDIT_REGULAR_FILE_GUARD =
	`if [ -L "$p" ]; then readlink -- "$p" 2>/dev/null; exit ${REMOTE_SYMLINK_EXIT}; fi; ` +
	`[ -e "$p" ] || exit ${REMOTE_MISSING_EXIT}; ` +
	`if [ -d "$p" ]; then exit ${REMOTE_DIRECTORY_EXIT}; fi; ` +
	`[ -f "$p" ] || exit ${REMOTE_SPECIAL_EXIT}; `;

/**
 * Map an edit transfer's reserved exit status to a {@link RemoteEditPathError} or,
 * for a checksum mismatch, a {@link RemoteFileChangedError}; other failures pass through.
 */
async function awaitEditTransfer(
	child: { exitedCleanly: Promise<unknown> },
	stdout: Uint8Array,
	remotePath: string,
): Promise<void> {
	try {
		await child.exitedCleanly;
	} catch (error) {
		if (!(error instanceof ptree.NonZeroExitError)) throw error;
		switch (error.exitCode) {
			case REMOTE_MISSING_EXIT:
				throw new RemoteEditPathError("missing");
			case REMOTE_SYMLINK_EXIT: {
				const target = new TextDecoder().decode(stdout).replace(/\n$/, "");
				throw new RemoteEditPathError("symlink", target || undefined);
			}
			case REMOTE_DIRECTORY_EXIT:
				throw new RemoteEditPathError("directory");
			case REMOTE_SPECIAL_EXIT:
				throw new RemoteEditPathError("special");
			case REMOTE_CHANGED_EXIT:
				throw new RemoteFileChangedError(remotePath);
		}
		throw error;
	}
}

/**
 * Fetch an existing regular file's bytes for an edit, refusing symbolic links,
 * directories, and special files ({@link RemoteEditPathError}) in the same
 * remote command that reads it. Fetches `maxBytes + 1` to detect truncation.
 */
export async function readRemoteFileForEdit(
	target: SSHConnectionTarget,
	remotePath: string,
	opts: RemoteFileReadOptions,
): Promise<RemoteFileReadResult> {
	const channel = await resolveTransferChannel(target);
	if (channel.kind === "windows") {
		return windowsReadFileForEdit(target, channel, remotePath, opts);
	}
	const command = `p=${quotePosixArgument(remotePath)}; ${EDIT_REGULAR_FILE_GUARD}exec head -c ${opts.maxBytes + 1} "$p"`;
	using child = await spawnSshCommand(target, wrapInPosixShell(channel.shell, command), opts);
	const raw = await child.bytes();
	await awaitEditTransfer(child, raw, remotePath);
	const truncated = raw.length > opts.maxBytes;
	return { bytes: truncated ? raw.subarray(0, opts.maxBytes) : raw, truncated };
}

/**
 * Rewrite an existing regular file in place with `content`, only while its POSIX
 * `cksum` still equals `checksum`, in one remote command: stdin is staged into a
 * temp beside the file first, then the guard, the checksum comparison, and the
 * in-place copy run together. A mismatch ({@link RemoteFileChangedError}), a
 * symbolic link, or a non-regular path ({@link RemoteEditPathError}) leaves the
 * file untouched. The temp is created under `umask 077`, so the new contents of a
 * private file are never readable by other users while staged; the in-place copy
 * keeps the file's own mode.
 */
export async function updateRemoteFileIfUnchanged(
	target: SSHConnectionTarget,
	remotePath: string,
	content: Uint8Array,
	checksum: string,
	opts: RemoteFileWriteOptions,
): Promise<void> {
	const channel = await resolveTransferChannel(target);
	if (channel.kind === "windows") {
		return windowsUpdateFileIfUnchanged(target, channel, remotePath, content, checksum, opts);
	}
	const tmp = quotePosixArgument(`${remotePath}.omp-tmp.${crypto.randomUUID()}`);
	const command =
		`p=${quotePosixArgument(remotePath)}; t=${tmp}; trap 'rm -f -- "$t"' 0; ` +
		`umask 077; cat > "$t" || exit 1; ` +
		EDIT_REGULAR_FILE_GUARD +
		// `read` splits the fields in every shell; `set -- $c` would not under zsh.
		`c=$(cksum < "$p" | { read -r crc size && printf '%s %s' "$crc" "$size"; }) || exit 1; ` +
		`[ "$c" = ${quotePosixArgument(checksum)} ] || exit ${REMOTE_CHANGED_EXIT}; ` +
		`cat "$t" > "$p"`;
	using child = await spawnSshCommand(target, wrapInPosixShell(channel.shell, command), opts, content);
	const out = await child.bytes();
	await awaitEditTransfer(child, out, remotePath);
}

/**
 * Read a remote file's raw bytes. Fetches `maxBytes + 1` so the caller can
 * distinguish an exactly-`maxBytes` file from a larger (truncated) one.
 *
 * Throws an `ENOENT`-coded error when nothing exists at the path (the exit status
 * says so, which login-shell stdout noise cannot fake), and `ptree.NonZeroExitError`
 * (carrying the remote stderr tail) when the file is unreadable or the host is unreachable.
 */
export async function readRemoteFile(
	target: SSHConnectionTarget,
	remotePath: string,
	opts: RemoteFileReadOptions,
): Promise<RemoteFileReadResult> {
	const channel = await resolveTransferChannel(target);
	if (channel.kind === "windows") return windowsReadFile(target, channel, remotePath, opts);
	const p = quotePosixArgument(remotePath);
	// On a failed read, nothing at the path (not even a dangling symlink) exits with the reserved status;
	// `head`'s own stderr stays the message either way.
	const command =
		`head -c ${opts.maxBytes + 1} ${p} || { s=$?; ` +
		`if [ ! -e ${p} ] && [ ! -L ${p} ]; then exit ${REMOTE_MISSING_EXIT}; fi; exit $s; }`;
	using child = await spawnSshCommand(target, wrapInPosixShell(channel.shell, command), opts);
	return await collectRead(child, opts);
}

/**
 * Write `content` to a remote file byte-exact. Stdin is always staged first into
 * a uniquely named temp in the destination directory (so the remote never blocks
 * on an unread pipe and a dropped connection lands in the temp, never the
 * destination). The destination then dictates the commit:
 *  - a directory — or a symlink to one, since the `-d` test follows links — is
 *    refused (a plain `mv tmp dir` would move the temp INTO it).
 *  - an existing non-symlink regular file is rewritten IN PLACE from the staged
 *    temp, preserving its inode and therefore its ordinary permission bits (a
 *    `0600` secret stays `0600` on overwrite), ACLs, xattrs, and hardlinks. The
 *    setuid/setgid bits may be cleared by the write (per POSIX). This commit is
 *    not fully atomic — a remote-side failure during the local temp->dest copy
 *    (e.g. the disk filling) can truncate the destination — but the slow network
 *    transfer has already landed in the temp, and the temp is removed on failure.
 *    It also needs write permission on the file itself (a read-only file is
 *    refused, not silently replaced).
 *  - an existing special file (FIFO/socket/device) is refused, not replaced.
 *  - anything else (a new path, a symlink to a non-directory, a dangling symlink)
 *    is committed with an atomic rename, which REPLACES a symlink with a regular
 *    file rather than writing through it (resolving the link target is not
 *    portable across the macOS/Linux hosts this stack supports).
 * Throws `ptree.NonZeroExitError` when the remote path is unwritable or the host
 * is unreachable.
 */
export async function writeRemoteFile(
	target: SSHConnectionTarget,
	remotePath: string,
	content: Uint8Array,
	opts: RemoteFileWriteOptions,
): Promise<void> {
	if (remotePath.endsWith("/")) {
		throw new Error("ssh://: destination is a directory path (trailing '/'); ssh:// write requires a file path");
	}
	const channel = await resolveTransferChannel(target);
	if (channel.kind === "windows") return windowsWriteFile(target, channel, remotePath, content, opts);
	const dest = quotePosixArgument(remotePath);
	const tmp = quotePosixArgument(`${remotePath}.omp-tmp.${crypto.randomUUID()}`);
	// Stage stdin into the temp first (so the remote never blocks on an unread
	// pipe and a dropped connection lands in the temp, never the destination).
	// An EXIT trap removes the staged temp on every exit path (staging failure,
	// in-place success, refuse branches, or a failed rename). Commit by
	// destination kind: a directory (or symlink to one; `-d` follows links) is
	// refused; an existing non-symlink regular file is rewritten IN PLACE
	// (preserving inode, permission bits, ACLs, xattrs, hardlinks; setuid/setgid
	// may clear); an existing special file (FIFO/socket/device) is refused;
	// anything else (a new path or a symlink to a non-directory) uses temp+rename,
	// replacing such a symlink rather than writing through it.
	const command =
		`t=${tmp}; trap 'rm -f -- "$t"' 0; ` +
		`mkdir -p -- "$(dirname "$t")" && ` +
		`cat > "$t" && { ` +
		`if [ -d ${dest} ]; then echo 'ssh://: destination is a directory' >&2; exit 1; ` +
		`elif [ -f ${dest} ] && [ ! -L ${dest} ]; then cat "$t" > ${dest} || exit 1; ` +
		`elif [ -e ${dest} ] && [ ! -L ${dest} ]; then echo 'ssh://: destination is a special file (not a regular file)' >&2; exit 1; ` +
		`else mv "$t" ${dest}; fi; ` +
		`}`;
	using child = await spawnSshCommand(target, wrapInPosixShell(channel.shell, command), opts, content);
	await child.exitedCleanly;
}

/** Classification of a remote path, used by the read handler's directory dispatch. */
export type RemotePathKind = "file" | "directory" | "other" | "missing";

/**
 * Classify a remote path with POSIX `test` (portable across Linux/BSD/macOS):
 * `directory`, regular `file`, `other` (special file), or `missing`.
 */
export async function statRemotePath(
	target: SSHConnectionTarget,
	remotePath: string,
	opts: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<RemotePathKind> {
	const channel = await resolveTransferChannel(target);
	if (channel.kind === "windows") return windowsStatPath(target, channel, remotePath, opts);
	const p = quotePosixArgument(remotePath);
	const command = `if [ -d ${p} ]; then echo directory; elif [ -f ${p} ]; then echo file; elif [ -e ${p} ]; then echo other; else echo missing; fi`;
	using child = await spawnSshCommand(target, wrapInPosixShell(channel.shell, command), opts);
	return await awaitPathKind(child);
}

/**
 * List immediate children as NUL-delimited type/name pairs, including dotfiles
 * and preserving whitespace/newlines in names. POSIX find's prune expression
 * limits traversal to one level; -exec passes names as argv, never shell text.
 * Read at most 1 MiB and refuse oversized listings instead of searching only
 * part of a directory. A find/cd failure propagates, not an empty listing.
 */
export async function listRemoteDir(
	target: SSHConnectionTarget,
	remotePath: string,
	opts: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<ShellFsDirEntry[]> {
	const channel = await resolveTransferChannel(target);
	let command: string;
	let stdin: Uint8Array | undefined;
	if (channel.kind === "windows") {
		command = powerShellCommand(channel.exe, windowsListScript(remotePath));
	} else {
		const classify =
			`for p do ` +
			`if [ -L "$p" ]; then t=symlink; elif [ -d "$p" ]; then t=dir; ` +
			`elif [ -f "$p" ]; then t=file; elif [ -p "$p" ]; then t=fifo; ` +
			`elif [ -S "$p" ]; then t=socket; elif [ -c "$p" ]; then t=char; ` +
			`elif [ -b "$p" ]; then t=block; else continue; fi; ` +
			`printf '%s\\000%s\\000' "$t" "\${p#./}"; done`;
		const script =
			`cd ${quotePosixArgument(remotePath)} && ` +
			`LC_ALL=C find . ! -name . -prune -exec ${channel.shell} -c ${quotePosixArgument(classify)} ${channel.shell} {} +\n`;
		// The script goes over stdin: as a `-c` argument its nested quoting passes through the login shell first, which
		// fish and csh parse differently from POSIX shells.
		stdin = new TextEncoder().encode(script);
		command = `${channel.shell} -s`;
	}
	using child = await spawnSshCommand(target, command, opts, stdin);
	const fields = new TextDecoder("utf-8", { fatal: true }).decode(await readCappedBytes(child)).split("\0");
	if (fields.pop() !== "" || fields.length % 2 !== 0) {
		throw new Error("ssh://: malformed directory listing (expected NUL-delimited type/name pairs)");
	}
	const entries: ShellFsDirEntry[] = [];
	for (let index = 0; index < fields.length; index += 2) {
		const fileType = fields[index];
		const name = fields[index + 1];
		if (!REMOTE_FILE_TYPES.has(fileType) || !name || name.includes("/") || name === "." || name === "..") {
			throw new Error("ssh://: invalid directory entry");
		}
		entries.push({ name, fileType: fileType as ShellFsFileType });
	}
	// JS sort is the order contract (mirrors buildDirectoryResource): dirs first, then by name.
	entries.sort(
		(a, b) =>
			Number(b.fileType === ShellFsFileType.Dir) - Number(a.fileType === ShellFsFileType.Dir) ||
			a.name.localeCompare(b.name),
	);
	return entries;
}

// ---------------------------------------------------------------------------
// Windows transfer driver
//
// A Windows OpenSSH host has no `head`/`cat`/`mv`/`test`, so the POSIX snippets
// above cannot run there. Each operation is instead one PowerShell script, sent
// as base64(UTF-16LE) through `-EncodedCommand`: `cmd.exe` (the default remote
// shell) never parses it, so no quoting layer ever sees a caller-supplied path.
// Payload bytes reach stdout through `[Console]::OpenStandardOutput()`, never
// `Write-Output`/pipes, so the transfer stays byte-exact regardless of the
// remote's output encoding or line-ending translation.
//
// Exit statuses mirror the POSIX driver (see the REMOTE_*_EXIT constants).
// ---------------------------------------------------------------------------

type WindowsChannel = Extract<TransferChannel, { kind: "windows" }>;

/** PowerShell literal: single-quoted, embedded quotes doubled, `$`/backticks never expand. */
function quotePowerShellLiteral(value: string): string {
	return `'${value.replaceAll("'", "''")}'`;
}

/** Helpers injected into every Windows transfer script: raw stdout, capped read, link refusal. */
const POWERSHELL_PRELUDE =
	"$ErrorActionPreference='Stop';" +
	// An unhandled terminating error is serialized to stderr as CLIXML (XML full of
	// `_x000D__x000A_`), which is what a failed transfer would show the user; write the
	// plain message instead and keep the generic status.
	"trap{[Console]::Error.WriteLine($_.Exception.Message);exit 1};" +
	// Progress records (`Preparing modules for first use.`) also arrive as CLIXML on stderr.
	"$ProgressPreference='SilentlyContinue';" +
	"$out=[Console]::OpenStandardOutput();" +
	"function Emit([byte[]]$b){if($b.Length -gt 0){$out.Write($b,0,$b.Length)};$out.Flush()};" +
	"function Read-Capped([string]$p,[int]$n){$fs=[IO.File]::Open($p,'Open','Read','ReadWrite');try{" +
	"$b=New-Object byte[] $n;$c=0;while($c -lt $n){$r=$fs.Read($b,$c,$n-$c);if($r -le 0){break};$c+=$r};" +
	"if($c -eq $n){return ,$b};$k=New-Object byte[] $c;[Array]::Copy($b,$k,$c);return ,$k}finally{$fs.Dispose()}};" +
	"function Refuse-Link($i){$t=$i.Target;if($t -is [array]){$t=$t[0]};" +
	"if($t){Emit ([Text.Encoding]::UTF8.GetBytes([string]$t))};exit 81};" +
	"function Stage($t){$in=[Console]::OpenStandardInput();$fs=[IO.File]::Create($t);try{" +
	"$in.CopyTo($fs)}finally{$fs.Dispose()}};" +
	// The update path stages under `umask 077` on POSIX so a private file's new contents
	// are never readable by others; Windows has no umask, so narrow the temp's DACL to
	// the owner instead. A volume without ACLs (FAT/exFAT) has nothing to narrow.
	"function Stage-Private($t){$in=[Console]::OpenStandardInput();$fs=[IO.File]::Create($t);try{" +
	"try{$a=Get-Acl -LiteralPath $t;$a.SetAccessRuleProtection($true,$false);" +
	"$a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(" +
	"[Security.Principal.WindowsIdentity]::GetCurrent().Name,'FullControl','Allow')));" +
	"Set-Acl -LiteralPath $t -AclObject $a}catch{};" +
	"$in.CopyTo($fs)}finally{$fs.Dispose()}};" +
	// Copy staged bytes over `$p` in place: streams, so the payload is never held in
	// memory twice, and reuses the file object, so ACLs and hardlinks survive.
	"function Commit($t,$p){$o=[IO.File]::Open($p,'Open','Write','ReadWrite');try{$o.SetLength(0);" +
	"$s=[IO.File]::Open($t,'Open','Read');try{$s.CopyTo($o)}finally{$s.Dispose()}}finally{$o.Dispose()}};";

/** `cmd.exe` rejects a longer command line with "The input line is too long". */
const CMD_LINE_LIMIT = 8191;

/**
 * Render `script` as one remote command line for `exe`.
 *
 * shortcut: the whole line rides `cmd.exe`'s limit, and base64(UTF-16LE) costs
 * 8 chars per 3 script chars — measured at a 242-char path: read 4682, update
 * 6502, write 6998, so `write` crosses 8191 near a 467-char path (update 559,
 * read 1559). Comfortable for MAX_PATH, not for long-path trees; a payload that
 * outgrows it needs scp plus a script file.
 */
function powerShellCommand(exe: WindowsChannel["exe"], script: string): string {
	const line = `${exe} -NoProfile -NonInteractive -EncodedCommand ${Buffer.from(script, "utf16le").toString("base64")}`;
	if (line.length > CMD_LINE_LIMIT) {
		throw new Error(
			`ssh://: the generated PowerShell command is ${line.length} chars, over cmd.exe's ${CMD_LINE_LIMIT}-char limit — shorten the remote path`,
		);
	}
	return line;
}

/**
 * Map `ssh://`'s canonical `/C:/Users/amy/x` form onto the native path PowerShell
 * understands (`C:/Users/amy/x`). Forward slashes stay: every .NET file API
 * accepts them, and keeping them avoids backslash escaping inside generated
 * scripts. UNC and device paths are refused — `ssh://` has no share syntax.
 */
function windowsRemotePath(remotePath: string): string {
	if (/^[\\/]{2}/.test(remotePath)) {
		throw new Error(
			"ssh://: UNC and device paths are not supported on Windows hosts; use a local drive path (/C:/…)",
		);
	}
	if (!/^\/[A-Za-z]:\//.test(remotePath)) {
		throw new Error(`ssh://: ${remotePath} is not an absolute Windows path; use /C:/… on Windows hosts`);
	}
	const native = remotePath.slice(1);
	// `C:/x.txt:stream` names an alternate data stream: `Get-Item` sees the base file,
	// so the read would silently report the wrong bytes (or "missing"). Refuse instead.
	if (native.slice(2).includes(":")) {
		throw new Error(`ssh://: ${remotePath} names an alternate data stream, which ssh:// cannot address`);
	}
	return native;
}

/** Digest matching `Get-FileHash -Algorithm SHA256` output, for {@link windowsUpdateFileIfUnchanged}. */
export function sha256Checksum(bytes: Uint8Array): string {
	return `sha256:${new Bun.CryptoHasher("sha256").update(bytes).digest("hex").toUpperCase()}`;
}

/** Decode a transfer's type keyword (both drivers emit the same four). */
async function awaitPathKind(child: ptree.ChildProcess): Promise<RemotePathKind> {
	const out = new TextDecoder().decode(await child.bytes()).trim();
	await child.exitedCleanly;
	return out === "directory" || out === "file" || out === "other" ? out : "missing";
}

/** Read a listing to its NUL pairs, refusing more than {@link DIRECTORY_MAX_BYTES} instead of truncating. */
async function readCappedBytes(child: ptree.ChildProcess): Promise<Uint8Array | undefined> {
	const buffer = new ConcatSink();
	let size = 0;
	for await (const chunk of child.proc.stdout) {
		size += chunk.length;
		if (size > DIRECTORY_MAX_BYTES) {
			throw new Error("ssh://: directory listing exceeds the 1 MiB limit; use a narrower directory scope");
		}
		buffer.append(chunk);
	}
	await child.exitedCleanly;
	return buffer.flush();
}

/** Shared read tail: drain stdout, map the "nothing at the path" status, cap at `maxBytes`. */
async function collectRead(child: ptree.ChildProcess, opts: RemoteFileReadOptions): Promise<RemoteFileReadResult> {
	// Drain stdout before awaiting exit so a full pipe can't deadlock the child.
	const raw = await child.bytes();
	try {
		await child.exitedCleanly;
	} catch (error) {
		if (error instanceof ptree.NonZeroExitError && error.exitCode === REMOTE_MISSING_EXIT) {
			throw Object.assign(new Error(error.message, { cause: error }), { code: "ENOENT" });
		}
		throw error;
	}
	const truncated = raw.length > opts.maxBytes;
	return { bytes: truncated ? raw.subarray(0, opts.maxBytes) : raw, truncated };
}

/**
 * `$HOME` equivalent: `[Environment]::GetFolderPath('UserProfile')`, rendered as
 * `/C:/Users/amy` so the URL layer keeps one absolute-path grammar per host.
 */
function windowsHomeScript(): string {
	return (
		`${POWERSHELL_PRELUDE}$h=[Environment]::GetFolderPath('UserProfile');if(-not $h){exit 1};` +
		`Emit ([Text.Encoding]::UTF8.GetBytes('/'+($h -replace '\\\\','/')))`
	);
}

async function windowsRemoteHome(
	target: SSHConnectionTarget,
	channel: WindowsChannel,
	opts: { signal?: AbortSignal; timeoutMs?: number },
): Promise<string> {
	using child = await spawnSshCommand(target, powerShellCommand(channel.exe, windowsHomeScript()), opts);
	const home = new TextDecoder("utf-8", { fatal: true }).decode(await child.bytes());
	await child.exitedCleanly;
	return home;
}

function windowsReadScript(remotePath: string, maxBytes: number): string {
	const p = quotePowerShellLiteral(windowsRemotePath(remotePath));
	return (
		`${POWERSHELL_PRELUDE}$p=${p};` +
		`if(-not (Test-Path -LiteralPath $p)){exit ${REMOTE_MISSING_EXIT}};` +
		`Emit (Read-Capped $p ${maxBytes + 1})`
	);
}

async function windowsReadFile(
	target: SSHConnectionTarget,
	channel: WindowsChannel,
	remotePath: string,
	opts: RemoteFileReadOptions,
): Promise<RemoteFileReadResult> {
	const script = windowsReadScript(remotePath, opts.maxBytes);
	using child = await spawnSshCommand(target, powerShellCommand(channel.exe, script), opts);
	return await collectRead(child, opts);
}

function windowsReadForEditScript(remotePath: string, maxBytes: number): string {
	const p = quotePowerShellLiteral(windowsRemotePath(remotePath));
	return (
		`${POWERSHELL_PRELUDE}$p=${p};$i=$null;` +
		`try{$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop}catch{exit ${REMOTE_MISSING_EXIT}};` +
		`if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){Refuse-Link $i};` +
		`if($i.PSIsContainer){exit ${REMOTE_DIRECTORY_EXIT}};` +
		`if(-not ($i -is [IO.FileInfo])){exit ${REMOTE_SPECIAL_EXIT}};` +
		`Emit (Read-Capped $p ${maxBytes + 1})`
	);
}

async function windowsReadFileForEdit(
	target: SSHConnectionTarget,
	channel: WindowsChannel,
	remotePath: string,
	opts: RemoteFileReadOptions,
): Promise<RemoteFileReadResult> {
	const script = windowsReadForEditScript(remotePath, opts.maxBytes);
	using child = await spawnSshCommand(target, powerShellCommand(channel.exe, script), opts);
	const raw = await child.bytes();
	await awaitEditTransfer(child, raw, remotePath);
	const truncated = raw.length > opts.maxBytes;
	const bytes = truncated ? raw.subarray(0, opts.maxBytes) : raw;
	// A truncated prefix has no digest worth guarding a write with.
	return { bytes, truncated, checksum: truncated ? undefined : sha256Checksum(bytes) };
}

function windowsUpdateScript(remotePath: string, tempRemotePath: string, digest: string): string {
	const p = quotePowerShellLiteral(windowsRemotePath(remotePath));
	const t = quotePowerShellLiteral(windowsRemotePath(tempRemotePath));
	return (
		`${POWERSHELL_PRELUDE}$p=${p};$t=${t};try{` +
		// Stage stdin first: a dropped connection lands in the temp, never the destination.
		`Stage-Private $t;` +
		`$i=$null;try{$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop}catch{exit ${REMOTE_MISSING_EXIT}};` +
		`if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){Refuse-Link $i};` +
		`if($i.PSIsContainer){exit ${REMOTE_DIRECTORY_EXIT}};` +
		`if(-not ($i -is [IO.FileInfo])){exit ${REMOTE_SPECIAL_EXIT}};` +
		`if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne ${quotePowerShellLiteral(digest)})` +
		`{exit ${REMOTE_CHANGED_EXIT}};` +
		`Commit $t $p` +
		`}finally{if(Test-Path -LiteralPath $t){Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue}}`
	);
}

async function windowsUpdateFileIfUnchanged(
	target: SSHConnectionTarget,
	channel: WindowsChannel,
	remotePath: string,
	content: Uint8Array,
	checksum: string,
	opts: RemoteFileWriteOptions,
): Promise<void> {
	if (!checksum.startsWith("sha256:")) {
		throw new Error("ssh://: this edit needs a sha256: checksum on a Windows host; re-open the file and retry");
	}
	const script = windowsUpdateScript(remotePath, `${remotePath}.omp-tmp.${crypto.randomUUID()}`, checksum.slice(7));
	using child = await spawnSshCommand(target, powerShellCommand(channel.exe, script), opts, content);
	await child.exitedCleanly;
}

function windowsWriteScript(remotePath: string, tempRemotePath: string): string {
	const p = quotePowerShellLiteral(windowsRemotePath(remotePath));
	const t = quotePowerShellLiteral(windowsRemotePath(tempRemotePath));
	return (
		`${POWERSHELL_PRELUDE}$p=${p};$t=${t};try{` +
		`$d=[IO.Path]::GetDirectoryName($p);if($d){[IO.Directory]::CreateDirectory($d)|Out-Null};` +
		`Stage $t;` +
		`if([IO.Directory]::Exists($p)){[Console]::Error.WriteLine('ssh://: destination is a directory');exit 1};` +
		`$i=$null;try{$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop}catch{$i=$null};` +
		// A file symlink is replaced (never written through), matching the POSIX commit rule.
		// A junction never reaches here: `[IO.Directory]::Exists` is true for one (even a
		// dangling one) and `[IO.File]::Delete` cannot unlink a directory reparse point.
		`if($null -ne $i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){[IO.File]::Delete($p);$i=$null};` +
		`if($null -ne $i){` +
		`if($i -is [IO.FileInfo]){Commit $t $p}` +
		`else{[Console]::Error.WriteLine('ssh://: destination is a special file (not a regular file)');exit 1}` +
		`}else{[IO.File]::Move($t,$p)}` +
		`}finally{if(Test-Path -LiteralPath $t){Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue}}`
	);
}

async function windowsWriteFile(
	target: SSHConnectionTarget,
	channel: WindowsChannel,
	remotePath: string,
	content: Uint8Array,
	opts: RemoteFileWriteOptions,
): Promise<void> {
	const script = windowsWriteScript(remotePath, `${remotePath}.omp-tmp.${crypto.randomUUID()}`);
	using child = await spawnSshCommand(target, powerShellCommand(channel.exe, script), opts, content);
	await child.exitedCleanly;
}

function windowsStatScript(remotePath: string): string {
	const p = quotePowerShellLiteral(windowsRemotePath(remotePath));
	return (
		`${POWERSHELL_PRELUDE}$p=${p};$i=$null;` +
		`try{$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop}catch{$i=$null};` +
		`if($null -eq $i){$k='missing'}elseif($i.PSIsContainer){$k='directory'}` +
		`elseif($i -is [IO.FileInfo]){$k='file'}else{$k='other'};` +
		`Emit ([Text.Encoding]::UTF8.GetBytes($k))`
	);
}

async function windowsStatPath(
	target: SSHConnectionTarget,
	channel: WindowsChannel,
	remotePath: string,
	opts: { signal?: AbortSignal; timeoutMs?: number },
): Promise<RemotePathKind> {
	using child = await spawnSshCommand(target, powerShellCommand(channel.exe, windowsStatScript(remotePath)), opts);
	return await awaitPathKind(child);
}

/** One level of `EnumerateFileSystemInfos`, emitted as NUL-delimited type/name pairs. */
function windowsListScript(remotePath: string): string {
	const p = quotePowerShellLiteral(windowsRemotePath(remotePath));
	return (
		`${POWERSHELL_PRELUDE}$n=[byte[]](0);` +
		`foreach($i in (New-Object IO.DirectoryInfo ${p}).EnumerateFileSystemInfos()){` +
		`if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){$k='symlink'}` +
		`elseif($i -is [IO.DirectoryInfo]){$k='dir'}else{$k='file'};` +
		`Emit ([Text.Encoding]::UTF8.GetBytes($k));$out.Write($n,0,1);` +
		`Emit ([Text.Encoding]::UTF8.GetBytes($i.Name));$out.Write($n,0,1)}`
	);
}

/**
 * Test-only surface: the exact remote command line each operation sends
 * (`powershell -EncodedCommand …`), so a test can execute it against a real
 * `cmd.exe` + PowerShell without a remote host. External code MUST NOT depend
 * on this.
 * @internal
 */
export const _windowsTransferScriptsForTests = {
	home: (exe: WindowsChannel["exe"]) => powerShellCommand(exe, windowsHomeScript()),
	read: (exe: WindowsChannel["exe"], remotePath: string, maxBytes: number) =>
		powerShellCommand(exe, windowsReadScript(remotePath, maxBytes)),
	readForEdit: (exe: WindowsChannel["exe"], remotePath: string, maxBytes: number) =>
		powerShellCommand(exe, windowsReadForEditScript(remotePath, maxBytes)),
	stat: (exe: WindowsChannel["exe"], remotePath: string) => powerShellCommand(exe, windowsStatScript(remotePath)),
	list: (exe: WindowsChannel["exe"], remotePath: string) => powerShellCommand(exe, windowsListScript(remotePath)),
	write: (exe: WindowsChannel["exe"], remotePath: string, tempRemotePath: string) =>
		powerShellCommand(exe, windowsWriteScript(remotePath, tempRemotePath)),
	update: (exe: WindowsChannel["exe"], remotePath: string, tempRemotePath: string, digest: string) =>
		powerShellCommand(exe, windowsUpdateScript(remotePath, tempRemotePath, digest)),
};
