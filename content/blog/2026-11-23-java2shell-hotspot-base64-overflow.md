---
title: "Java2Shell: a Base64 decoder, a fast CPU instruction set, and a heap overflow hiding in every Basic auth header"
date: 2026-11-23
week: "Nov 16 – Nov 22, 2026"
category: "Vulnerabilities"
severity: "High"
excerpt: >-
  CVE-2026-114938, also called Java4Shell, is a heap overflow in the HotSpot JVM's AVX-512
  Base64 fast path. Any server that decodes attacker-supplied Base64 on the right CPU can be
  crashed with one request. Code execution is harder, and so far there are scans but no
  confirmed compromises.
---
The name invites comparison with Log4Shell, and the comparison is half right. Like Log4Shell, CVE-2026-114938 lives in plumbing almost every Java application uses without thinking about it — here, `java.util.Base64`. Unlike Log4Shell, turning it into code execution is genuinely hard, it depends on the CPU your server happens to run on, and as of this week there is no confirmed in-the-wild compromise.

That makes it a good test of whether an organization can patch a JVM fleet *before* the exploitation headlines arrive.

## What happened

On November 17, Oracle's Critical Patch Update and the OpenJDK vulnerability group published fixes for CVE-2026-114938, credited to Albert Yang and Quang Luong of Calif. Calif calls it **Java4Shell**; several other researchers and vendors use **Java2Shell**. Oracle uses neither name.

The crash itself had been visible for months. An Adoptium issue raised it publicly in June, an upstream fix was proposed in September and closed without being merged, and Calif reported it to Oracle with a working exploit on October 24. Accounts of the final disclosure differ: some describe a coordinated release, while Sweet Security reports Calif saying details had leaked before the fix was ready.

Fixed builds landed the same day for every supported affected line:

| Java line | Affected | Fixed in |
|---|---|---|
| 17 | 17.0.6 and later | 17.0.21.1 |
| 21 | all prior builds | 21.0.13.1 |
| 25 | all prior builds | 25.0.5.1 |
| 27 | all prior builds | 27.0.1.1 |

Corretto, Temurin, Azul Zulu, SapMachine and Red Hat followed within about two days. Non-LTS lines 18–20, 22–24 and 26 contain the bug but get no fix. Standard Java 8 and 11 builds are not affected, with exceptions such as Oracle's Java SE 8 Enterprise Performance Pack and Azul Prime. One source lists a patched 11.0.33.1 build, so check your vendor's advisory if you run unusual 11 builds.

## How the bug works

HotSpot ships hand-written CPU fast paths, called *intrinsics*, for hot library methods. One of them decodes Base64 using AVX-512 VBMI vector instructions. When the input ends in `=` padding, the intrinsic's output-size calculation can go negative, and a masked vector store then writes past the end of the output buffer. Java's ordinary decoder does throw the expected `IllegalArgumentException` — but only *after* the out-of-bounds write has already happened.

SecurityCipher's lab measured the overflow directly: a 65-byte input (64 `A` characters plus `=`) makes the decoder allocate 50 bytes and write 62 bytes past the end. Other write-ups put it at 62–64 bytes.

Several conditions all have to be true:

- **CPU:** x86-64 with AVX-512 VBMI (Red Hat lists the flags as `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2`). That means Intel Ice Lake and newer Xeons and AMD Zen 4/Zen 5. In the cloud this includes common families such as AWS C6i/M6i/R6i and the 7th-generation Intel and AMD instances, GCP C3/C4/N4 and Azure Dsv5/Dsv6. **Arm64 (Graviton and similar) is not affected**, and neither is the default AWS Lambda environment.
- **JIT state:** the vulnerable code path only exists once the C2 compiler has compiled the decoder, which on a busy server is the normal state. After one malformed input the method is deoptimized, so a second probe can look clean. That doesn't mean you're safe — a few thousand normal decodes re-arm it.
- **Reachability:** the attacker needs their Base64 to reach `java.util.Base64`. In practice that's everywhere: HTTP Basic `Authorization` headers, JWTs (including common libraries like Auth0 java-jwt), SAML messages, CSRF tokens, JSON binary fields and message-queue payloads. `Base64.getMimeDecoder()` reportedly avoids the vulnerable path.

## Crash versus takeover

This is the part that separates Java2Shell from Log4Shell:

- **Crashing a JVM is trivial.** One header can do it. Calif names pre-auth targets including Keycloak, Jira, Confluence, Jenkins, Artifactory and PingFederate, and post-auth paths in Kafka, Solr and Elasticsearch.
- **Code execution is application-specific.** VulnCheck describes it as needing per-target heap grooming plus a memory leak. Calif is withholding product exploit chains; a memory-corruption reproducer is public. OX Security estimates that well under 1% of Java instances are realistically open to takeover, versus about 0.8% that can be crashed remotely.

On scoring, Oracle rates it **8.1 (CVSS 3.1, attack complexity high)**, Red Hat **9.8**, and Calif **9.2 under CVSS 4.0**. These aren't contradictions so much as different scales and assumptions. For prioritization, "remote, unauthenticated, one-request DoS against your identity provider" is reason enough to patch quickly.

## Exploitation status

Scanning was reported from November 18, and watchTowr reported a `java4shell-recon` user agent alongside blind trigger attempts. GreyNoise had logged a few hundred trigger-shaped requests from a handful of addresses, with zero successful intrusions on its sensors. The CVE is **not in CISA's KEV catalog** as of this week. AWS says it has no evidence of exploitation.

One warning: several GitHub repositories advertising a "Java2Shell exploit" are scanners, crash heuristics or unrelated code, and OX reports some contain malware. Don't run them on anything you care about.

## What it means for defenders

**1. Find out whether you're actually exposed.** Three checks, per host or container:

```bash
grep -o -w -m1 avx512vbmi /proc/cpuinfo        # does the CPU have it?
jcmd <pid> VM.version                           # what the running JVM really is
find / -type f -name release -exec grep -H '^JAVA_VERSION=' {} + 2>/dev/null   # bundled JDKs
```

The last one matters: Jenkins, Keycloak, Atlassian Data Center, Elasticsearch and many appliances ship their own runtime, and updating the system JDK won't touch them.

**2. Patch and restart.** A fixed JDK on disk changes nothing for a JVM that's already running. Rebuild container images rather than patching them in place.

**3. If you can't patch yet, disable the intrinsic.** Start the JVM with `-XX:-UseBASE64Intrinsics`. Socura notes some vendor docs pair it with `-XX:+UnlockDiagnosticVMOptions`. Either way, confirm it took effect in the live process with `jcmd <pid> VM.flags -all | grep UseBASE64Intrinsics`. The broader `-XX:UseAVX=2` also works but stops Arm64 JVMs from starting, so don't push it through a shared `JAVA_TOOL_OPTIONS` across a mixed fleet.

**4. Watch for the symptoms.** New `hs_err_pid*.log` files, JVM restart loops, and bursts of Base64 `IllegalArgumentException`s are the clearest signals. At the edge, `Authorization` headers carrying long, padded Base64 that doesn't decode to sensible credentials are worth flagging. Most access logs don't record that header, so this needs WAF or proxy logging, not just web-server logs.

The ingredients for a bad month are all here: a public root cause, a public reproducer, active scanning, and CPU-dependent exposure that most asset inventories don't track. The organizations that come out fine will be the ones that treated this week's DoS bug as next month's RCE.

*Further reading: [Beamreach's running status page](https://beamreach.ai/docs/java2shell.html), [Socura threat alert](https://socura.co.uk/threat-alerts/java2shell-cve-2026-114938), [Sweet Security on which workloads are at risk](https://www.sweet.security/blog/java4shell-cve-2026-114938-which-java-workloads-are-actually-at-risk), [SecurityCipher's hands-on lab](https://securitycipher.com/2026/11/18/java2shell-cve-2026-114938-lab/), and [MQTec's check-and-fix guide](https://www.mqtec.de/en/blog/java4shell-critical-java-vulnerability/).*
