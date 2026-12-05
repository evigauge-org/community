**How the Security Advisories feed works** (pinned)

This category is a high-signal alert feed for **AI-and-adjacent** security issues — not a firehose.

**What lands here**
- CVEs in AI frameworks and libraries (LangChain, LlamaIndex, transformers, vLLM, Triton, Ollama,
  vector DBs, serving stacks, provider SDKs, …).
- Cybersecurity issues in the broader stack when they clearly affect AI systems.
- Frontier-AI security discoveries that may not have a CVE yet.

**How it gets here**
1. A scanner checks the GitHub Advisory Database and the CISA KEV catalog on a schedule.
2. In-scope items become **proposals** for maintainers to review.
3. A maintainer approves — and only then is an advisory **published here**, re-fetched from its
   authoritative source (so what you read is the real advisory, not an edited copy).

Known-exploited (CISA KEV) items are flagged **⚠️ Known exploited — patch urgently**.

**You can help**
- **Get alerted:** Watch → Custom → **Discussions**.
- **Discuss:** reply with mitigations, detection ideas, or real-world impact.
- **Flag something we missed:** open an
  [advisory proposal](../issues/new?template=advisory-proposal.yml) — including non-CVE discoveries.

Questions about the feed itself? Reply below.
