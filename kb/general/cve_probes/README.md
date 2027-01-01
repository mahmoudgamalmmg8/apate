# APATE Safe Non-Destructive Level 2 CVE Probes

Place strictly read-only (`GET`, `HEAD`, `OPTIONS`) declarative YAML probes here (or pass `--probes-dir <dir>` to `./apate <fw> --dynamic-cve` / `./apate cve probe`).

APATE automatically enforces:
- **Loopback-only (`127.0.0.1`) zero-SLIRP bridge** (zero guest internet, optional `--proxy burp` / `caido` / `zap`).
- **Read-only HTTP methods only** (`GET`, `HEAD`, `OPTIONS`); mutating or destructive requests are refused.
- **Epistemic honesty:** Set `can_prove_fixed: false` on header/banner probes so missing/stripped `Server:` headers report `PROBE_INCONCLUSIVE` instead of falsely claiming a CVE is patched.

## Example Probe (`CVE-2018-18778.yaml`)

```yaml
id: CVE-2018-18778
description: Safe banner/header check for unpatched mini_httpd versions (< 1.30)
method: HEAD
path: /
vulnerable_status: [200, 301, 302, 401, 403]
vulnerable_header_contains: "mini_httpd/1.19"
can_prove_fixed: false
```
