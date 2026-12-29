# Security policy

Vigil 0.2.x is an experimental Windows desktop scanner. Only the latest published build is maintained. Keep your system protections enabled. A clean scan does not establish that a file is safe to run.

## Reporting a problem

Use **Security → Report a vulnerability** on GitHub if available. Otherwise open an issue requesting a private contact channel without including exploit details, executable files, local paths, private logs or malware samples. For false positives, share the rule ID, version and a minimal harmless reproduction.

## Trust boundaries

- Run without elevation from a directory you control. Treat DLLs, the scanner distribution and every rule file as trusted executable inputs. Obtain releases from the project repository and compare checksums. The binaries are unsigned.
- Local scans read files without launching them. Archive entries are processed in memory. Parsing of untrusted data takes place in the scanning process. There is no separate sandbox. Native parser defects, resource exhaustion, file replacement races and unsupported formats are residual risks.
- ZIP inspection supports ordinary, single-volume ZIP archives that start with a local file header. Limits apply to entry count, compression ratio, depth and decoded size. Encrypted archives, ZIP64 and multipart archives are unsupported. Other containers can be scanned as raw bytes. Some formats may not be recognized as containers.
- The watcher is best effort. It can miss events and it cannot prevent a file from being opened. Vigil does not install a service or enforce access control.
- Vigil uses local detection rules and hash lists. Other installed security software may independently block access or apply its own policies. Vigil does not change those policies.
- Last 60 desktop reports are protected with Windows DPAPI for the current user. This does not isolate reports from other processes running as that user. Exported JSON and CLI output can contain sensitive paths and are plaintext. Do not publish them.
- No rule downloads or remote submissions are implemented by the local engine. The build downloads pinned archives over HTTPS and verifies their SHA-256 checksums. Update the executable and detection data together.
