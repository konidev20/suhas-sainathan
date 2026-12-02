---
title: "PHP2Shell: two bugs in PHP itself, an embargo that leaked a day early, and exploitation within hours of the patch"
date: 2026-10-26
week: "Oct 19 – Oct 25, 2026"
category: "Vulnerabilities"
severity: "Critical"
excerpt: >-
  CVE-2026-109618 and CVE-2026-109619 are unauthenticated remote code execution bugs in PHP's
  own request handling, not in any framework or plugin. The fix landed on October 21, honeypots
  caught exploitation the same day, and CISA added both to KEV five days later.
---
Most PHP security news is about something running *on* PHP: a WordPress plugin, a Laravel package, a forgotten admin panel. PHP2Shell is different. The two vulnerabilities behind the name, CVE-2026-109618 and CVE-2026-109619, sit in the PHP runtime's own request lifecycle. They are reachable before a single line of application code runs, need no credentials and no user interaction, and both carry a CVSS v4.0 score of 9.2.

That combination — core runtime, pre-authentication, enormous install base — is why this was the vulnerability story of the week, and why it deserves more attention than a typical "patch your CMS" advisory.

## What happened

PHP received the first reports in August. The fix was planned for a coordinated release on October 22, but on October 20 the embargo leaked: screenshots and videos of an exploit tool called "PHP2Shell" began circulating, and the PHP project pulled the release forward to October 21 at 14:00 UTC. watchTowr publicly confirmed the bugs were real that day and said it had reproduced CVE-2026-109618.

The fixed versions are **PHP 8.5.12, 8.4.27, 8.3.36 and 8.2.35**. Every earlier release on those branches is affected, and researchers report the underlying issues reach back as far as PHP 5. Branches 8.1 and older get no binary releases, only source-level backports for 7.4, 8.0 and 8.1 — which in practice means most end-of-life installs will stay vulnerable.

Exploitation was not a theoretical next step. watchTowr's honeypots recorded attempts on October 21, the day the patch shipped, and Sophos cites Amazon Threat Intelligence seeing an attempt as early as October 17, before public disclosure. CISA added both CVEs to the Known Exploited Vulnerabilities catalog on October 26.

## How the two bugs work

The two CVEs are different failure modes of the same idea: PHP cleaning up or reusing internal state that it shouldn't trust.

- **CVE-2026-109618 — "RCE via out-of-memory corruption."** An attacker crafts a request that makes PHP run out of memory partway through setting up the request. The cleanup code that runs afterwards then trusts internal structures that were only half built. Sources differ on the exact trigger: Abstract Security describes an oversized URL-encoded field name (roughly 1 MB), while Qualys points to multipart-body triggers.
- **CVE-2026-109619 — "RCE via stale global state."** Some internal state outlives the request memory it points at, so the *next* request handled by the same worker acts on freed memory. Qualys notes that the same use-after-free can leak memory contents, including passwords, tokens and API keys. Session upload progress tracking, which is enabled by default, is one confirmed path to this bug, though not necessarily the only one.

Every web-facing way of running PHP is affected: PHP-FPM, mod_php, php-cgi, FrankenPHP and LiteSpeed. **mod_php is the highest-risk configuration**, because the exploit completes inside the Apache worker before your application gets control. Researchers have demonstrated code execution on mod_php with default memory limits and the prefork MPM; PHP-FPM exploitation depends more on application conditions.

The attack complexity is rated high, and that's fair: this is memory corruption, and reliable exploitation takes work. But public proof-of-concept requests are only about 450 bytes, and a leaked weaponized tool existed before most defenders had heard the name.

## The fix wasn't the end of it

Two follow-on issues are worth tracking:

- **CVE-2026-115560**, a separate session-upload-progress code execution path. On October 23 the PHP project issued an informational advisory recommending `session.upload_progress.enabled=0` until its next regular bugfix release.
- *Update (Nov 20):* **CVE-2026-129481 and CVE-2026-129182** address *incomplete* fixes for CVE-2026-109619 in the October releases. They are fixed in PHP 8.5.13, 8.4.28, 8.3.37 and 8.2.36, released November 19. CVE-2026-129481 affects 8.3, 8.4 and 8.5; CVE-2026-129182 affects 8.5 only. PHP 8.2 is affected by neither. No exploitation of these had been reported as of November 20.

The lesson is the same one the N-central bypass taught in August: when a patch closes a *class* of bug in a hurry, assume more fixes are coming.

## Why it matters

- **The install base is the threat model.** Qualys counted around 167 million PHP installs across its customer base, about 73% of them internet-facing and roughly 110 million on end-of-life branches that will never get a binary fix. Even a tiny exploitation success rate is a very large number of servers.
- **Application-layer controls may not see it.** Because the bug fires during request setup, in-process protections such as RASP agents or application-embedded WAFs may never get the chance to inspect the request, as Sophos warns. Edge filtering helps; it is not a substitute for patching.
- **No attribution, no IOCs.** As of this writing, none of the major write-ups attribute the exploitation or publish payload-level details or indicators. You are hunting by behavior, not by hash.

## What it means for defenders

**Patch first.** Moving to the November releases (8.5.13 / 8.4.28 / 8.3.37 / 8.2.36) covers both the original CVEs and the incomplete-fix follow-ups. Restart every PHP worker afterwards, and verify the version the *web* SAPI is running through `phpinfo()` — the CLI `php -v` can lie about what Apache or FPM actually loaded.

**If you can't patch today**, the interim settings published by PHP, NCSC-NL, Sophos and Abstract are:

- `session.upload_progress.enabled=0` in `php.ini` or the FPM pool config. `ini_set()` and `.user.ini` are too late in the request to help.
- `memory_limit=-1` to blunt the out-of-memory trigger for CVE-2026-109618, with the obvious resource-exhaustion trade-off.
- `pm.max_requests=1` on PHP-FPM to stop state carrying between requests (CVE-2026-129481), and `fatal_error_backtraces=0` on PHP 8.5 (CVE-2026-129182).
- `file_uploads=Off` where uploads aren't needed, and blocking multipart POSTs at the edge for endpoints that never accept them.
- Avoid `RLIMIT_AS`/`RLIMIT_DATA` as a mitigation; researchers specifically warn against it.

None of these fully closes the vulnerability on its own. They reduce exposure until you can patch.

**Hunt for these signals:**

- Multipart POSTs to endpoints that don't accept uploads, especially requests containing a `PHP_SESSION_UPLOAD_PROGRESS` field alongside `PHPSESSID`.
- Memory-exhaustion fatals and worker segfaults in PHP and web-server logs, including "in Unknown on line 0" errors and Apache `AH00052` child-exit entries.
- Unusually large POST bodies or bursts from a single source.
- Files created by the web user in web roots, `/tmp`, `/dev/shm` or `/var/tmp`; new cron entries or `authorized_keys` changes.
- Unexpected child processes or outbound connections from PHP or web-server workers.

Finally, inventory the PHP you don't think about: vendor appliances, licensing portals and "temporary" admin tools. NCSC-NL is tracking nearly a thousand affected products, and Sophos took one of its own legacy portals offline on October 21 because it ran a vulnerable PHP build. If a security vendor had one, you probably do too.

*Further reading: [watchTowr's rapid reaction](https://watchtowr.com/intelligence/php-remote-code-execution-php2shell/) and [FAQ](https://watchtowr.com/intelligence/php-cve-2026-109618-faq/), [Sophos advisory](https://www.sophos.com/en-us/security-advisories/sophos-sa-20261021-php2shell), [NCSC-NL operational tracker](https://github.com/NCSC-NL/php2shell), [Abstract Security's analysis](https://www.abstract.security/blog/php2shell-critical-php-rce-vulnerabilities-cve-2026-109618-and-cve-2026-109619), and [Qualys](https://blog.qualys.com/vulnerabilities-threat-research/2026/10/20/php-announces-critical-security-release-for-two-vulnerabilities).*
