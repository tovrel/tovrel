# Contributing to Tovrel

Thanks for your interest. Tovrel is at the **design stage**, and there is no code
to build or run yet. It is currently maintained by one person, so replies may
take a while. Issues and pull requests are welcome in English or Chinese.

## What helps most right now

- **Finding holes in the design.** Read [ARCHITECTURE.md](ARCHITECTURE.md) and
  tell us how you would get around it.
- **Answering an [open question](ARCHITECTURE.md#open-questions).** Results from
  a small experiment are especially useful. Include the steps, versions and
  machine you used.
- **Improving the documentation**, including the Chinese README.

To report a vulnerability in released code, follow [SECURITY.md](SECURITY.md)
instead of opening a public issue. Weaknesses in the published design can be
discussed openly.

## Before you start

Small fixes can go straight to a pull request. For anything larger, please open
an issue first so you don't spend time on something that doesn't fit the plan.

Once there is code, some parts will need more care than others:

| Area | What to do |
| --- | --- |
| Console, agent loop, service definitions and documentation | Pull requests are welcome. Discuss large changes first. |
| Proxies, connectors, isolation, authentication and installer | Open an issue before making changes. |
| **Guard, vault and workspace launcher** | Always open an issue first. Changes must be small, and we will usually decline features that can live elsewhere. |

We won't accept changes that:

- add an option to run the agent without isolation, or in a normal container when
  gVisor can't run
- let callers choose commands, file paths, accounts or permissions for the
  workspace launcher
- add an "approve everything" switch
- put real credentials inside a workspace, or let one use the network without
  going through the network proxy
- give a private workspace direct internet access, or let it become open again
- add a limit without explaining where it comes from, which tasks it affects and
  what users can do when they reach it
- use the agent's own description to decide what is allowed or what an approval
  card presents as fact
- allow an action because a prompt-injection check found nothing

## Pull requests

- Keep each pull request to one change, and explain why it is needed.
- Say what you tested and what you didn't.
- Add tests when you change behaviour. If a change affects a security boundary,
  include a test that tries to break it.
- Don't remove or weaken a security test just to make a change pass.
- If a change affects a security claim, update the claim in the same pull
  request. Say which setup it applies to.
- Never include real credentials, private emails or personal data, including in
  tests, logs and screenshots.
- Explain why any new dependency is needed, and check that its license is
  compatible with Apache-2.0.

## Using AI tools

You may use AI tools, but you are responsible for everything you submit. Review
it, make sure you understand it and be ready to explain it. Coding agents should
follow [AGENTS.md](AGENTS.md).

## Sign your commits (DCO)

We use the [Developer Certificate of Origin 1.1](https://developercertificate.org/)
(DCO), not a contributor license agreement. Please read it. By adding a sign-off
to a commit, you certify that the DCO's statements are true for that
contribution, including that you have the right to submit it under the project's
license.

Use `-s` to add the sign-off:

```bash
git commit -s
```

This adds a line with the name and email address from your Git settings:

```text
Signed-off-by: Your Name <you@example.com>
```

**This line will be public.** If you want to keep your email address private, you
can use the `noreply` address that GitHub provides.

To add a missing sign-off to your latest commit, run:

```bash
git commit --amend -s --no-edit
```

If you have already pushed that commit, you will need to update your branch with
`git push --force-with-lease`.

A person must decide to sign off. AI tools must not do it on their own.

## License

Contributions are accepted under the [Apache License 2.0](LICENSE). You keep the
copyright to your work.
