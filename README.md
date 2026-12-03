# Tovrel

[简体中文](README.zh-CN.md)

**A private AI agent you host yourself, designed so that the agent never has to be trusted.**

> **Status: design stage. There is no working code in this repository yet.**
> Everything below describes what we are building. Nothing here has been
> implemented, tested or audited, so please don't rely on it for security.

## The idea

An agent that can handle your email and run code is useful because it has
access to your life. It is risky for the same reason. A web page or an email can
talk a model into doing something you never asked for, and an agent that holds
your passwords can then give them away.

Tovrel starts by assuming this will happen. The whole agent, including its
code, its tools and the model's output, runs inside an isolated computer that is
treated as already compromised. Separate code outside that computer keeps the
credentials and controls each way out.

## How it is meant to work

- **Each task has its own isolated computer, called a workspace.** Tasks can run
  in parallel, and background programs can keep running while the agent waits.
  Long tasks have no fixed limit on time or steps. They follow the budget and
  any deadline you set.
- **No real credentials in a workspace.** There are no model keys or account
  passwords inside it. Starting in 0.3, if a tool needs to call another service,
  it can use a public placeholder with no access of its own. A separate
  connector will use the real credential, only for allowed requests to a host
  you have approved.
- **Open tasks can use the internet normally.** They can research online, use
  Git and install packages without fixed limits. They can't access your
  accounts, private files or private memory.
- **Private tasks can't access the internet directly.** Before a task can read
  your email, all its internet connections must be closed. It can't become open
  again. If a private task needs public information, you approve the full text
  that leaves it, and a new open task does the search. You can edit the text
  first. **This doesn't prevent every leak**, as explained below.
- **You approve what will actually be sent.** When the agent wants to send an
  email, the guard stores the message, and the approval card is built from that
  stored copy, including every recipient and attachment. What gets sent is the
  stored copy. The agent's own explanation is shown separately and marked as
  unverified.
- **No "approve everything" switch.** You can allow narrow actions, such as
  organising emails that match certain conditions. We also plan to allow one
  automatic reply after each valid new email from an address. Only the task
  created for that email can send it, and you must view the previous reply
  first. **By default, it can't use your other private content**, such as other
  emails. If that content is needed, the reply needs your approval. Other
  actions that can't be undone always ask.
- **Quiet by default.** The agent doesn't call the model while it waits. Related
  updates are grouped, but a new type, such as a failure, can notify you again.
- **Your choice of model.** You can use a hosted provider or a local model. Only
  tested models at official addresses can handle private tasks by default. You
  can allow others one at a time.

Everyday use, including setup, approvals and activity history, is meant to
happen in a graphical console that works on desktop and mobile.

## What it won't protect against

We would rather say this up front:

- **The host is trusted.** If someone takes over the machine Tovrel runs on,
  none of these protections hold.
- **A small part of Tovrel needs root privileges.** A separate program starts
  and stops workspaces. It accepts only fixed requests and doesn't process web
  pages, emails or model output, but a serious bug could still affect the whole
  machine.
- **Some data can still leak.** You could approve content that contains private
  information, or share it with an open task. Two workspaces on the same machine
  could also pass information through CPU, memory, disk use or waiting times.
  Downloaded files may access the internet when you open them. We plan to
  publish our measurements and what they don't cover.
- **Automatic replies could reveal other emails if you allow it.** By default,
  they can't use private content other than the email that triggered them. If
  you allow more, a contact who is malicious, or whose account has been taken
  over, could use a reply to get it. Limiting who receives the reply doesn't
  prevent this. Even by default, replies could be wrong.
- **Open tasks can still misuse your internet connection.** They are blocked
  from known local networks, including nearby devices with public IPv6
  addresses. Schools and companies may need to add other internal ranges,
  because we can't detect them all. Hostile code could still make harmful
  requests and get your IP address blocked or reported. Version 0.1 can't be
  released until the safeguards and abuse tests are complete.
- **Your model provider sees what the model sees**, which can include your
  emails. If that is a problem, use a model that runs on your machine. Don't
  rely on the address alone: some local services can use cloud models.
- **Version 0.1 will have known gaps.** If the process that serves the console
  is compromised, it can read all the email available through the connector and
  send it to the internet. It can also see passwords you enter in the console
  and show you false approval cards. You can enter passwords in the host
  terminal instead. If you have allowed automatic replies or email organising,
  it can misuse those permissions within their scope. It can also falsely report
  that you viewed the previous automatic reply. We plan to fix the password and
  approval-card problems in 0.2. The gaps are listed in
  [ARCHITECTURE.md](ARCHITECTURE.md#what-01-will-and-will-not-guarantee).

## Roadmap

| Version | Planned scope |
| --- | --- |
| **0.1 preview** | Separate workspaces, parallel and long-running tasks, open and private tasks, email with approvals, web console and setup wizard. A browser without account logins may be included after testing. Not recommended for your main email account. |
| **0.2** | Browser access to signed-in websites, after a redesign; further separation of host services; and a desktop app |
| **Later** | Calendars, Microsoft email accounts, remote MCP servers, a relay you can host yourself and a mobile app, ordered by feedback |
| **1.0** | Published acceptance tests passed and an external security review completed |

There are no release dates. Version 0.1 is planned for Linux hosts with systemd
250 or later. This excludes Ubuntu 22.04. gVisor must also be able to run. The
current version needs Linux 5.6 or later. It supports x86-64, and ARM64 systems
with 4 KB or 64 KB memory pages, but not 16 KB. Raspberry Pi 5 uses 16 KB pages
by default. Ubuntu 24.04 still needs to be tested with AppArmor. **If gVisor
can't run, Tovrel won't use a weaker type of container instead.** During setup,
you'll reserve disk space for workspaces. Other programs won't be able to use
it.

## Planned technology

| Part | Technology |
| --- | --- |
| Host services | Rust |
| Agent loop, inside each workspace | Rust, as a separate program from the host services |
| Console | TypeScript, React, Tailwind CSS 4, Base UI and shadcn |
| Isolation | gVisor and systemd, with a small root program that starts workspaces. Still to be tested |

## Get involved

At this stage, the most useful help is to look for holes in the design. Start
with [ARCHITECTURE.md](ARCHITECTURE.md), then see
[CONTRIBUTING.md](CONTRIBUTING.md). Issues are welcome in English or Chinese.

To report a vulnerability, follow [SECURITY.md](SECURITY.md). If you use a
coding agent to contribute, have it read [AGENTS.md](AGENTS.md) first.

## License

[Apache License 2.0](LICENSE)
