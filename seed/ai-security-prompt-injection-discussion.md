**Discussion: what actually stops prompt injection in production?** 🛡️

Prompt injection is the one that keeps showing up — in RAG pipelines, in agent tool-use, in anything
that reads untrusted text. The research is noisy and the vendor claims are louder. So let's compare
real experience.

Some angles to get us started:

- **Isolation:** do you separate instructions from data (structured prompts, delimiters, dedicated
  roles)? Does it hold up against indirect injection from retrieved documents?
- **Least agency:** how do you bound what a tool-calling agent can *do* when it's been talked into
  something — allowlists, human approval on risky actions, scoped credentials?
- **Detection:** are you monitoring for the signatures — unexpected tool calls, data egress,
  instruction-override phrases — or only finding out after?
- **Evaluation:** do you have a red-team suite that runs on every prompt change, or is it ad hoc?

What has genuinely moved the needle for you, and what turned out to be theater? War stories welcome
— especially the ones that got through.
