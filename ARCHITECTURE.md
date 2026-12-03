# Architecture

> **This is a design, not a description of working software.** Nothing here has
> been implemented. Several choices depend on experiments that we haven't run
> yet; see [Open questions](#open-questions).

## Principles

1. **The agent is untrusted.** This includes the model's output, the agent loop,
   its tools and anything it installs. We assume its computer has already been
   compromised.
2. **There are only a few ways out, and each one is guarded.** Code outside the
   agent's computer makes the decision based on what would actually be sent, not
   on what the agent says about it.
3. **One instance serves one person.** Any future hosted version would give each
   user a separate machine.
4. **The console is part of the product.** Everyday use must not require a
   terminal or editing configuration files.
5. **Protection must leave the agent useful.** We control where data can go
   instead of limiting how much work the agent can do. A limit needs a clear
   source, such as a user setting, available resources or test results. Any new
   limit must explain which tasks it affects and what users can do when they
   reach it.

## Overview

```text
  Your device (console, device key)
          |
          |  HTTPS
          v
+--------------------------- host (trusted) ----------------------------+
|                                                                       |
|   gate ------ signed approvals -----> guard ------ permits ---> vault |
|    |                                    ^                             |
|    | messages                           | "is this allowed?"          |
|    v                                    |                             |
|   core                  model proxy, network proxy, connectors        |
|    |                                    ^                             |
+----|------------------------------------|-----------------------------+
     | via the launcher                   | separate sockets for each
     v                                    | workspace
+-------------- one workspace per task (untrusted) ---------------------+
|   agent loop, tools, background programs, files                       |
|   no network card, no DNS, no real credentials                        |
+-----------------------------------------------------------------------+
```

A **workspace** is an isolated computer used for one task. The agent loop runs
inside it. It submits new content, asks for the model's next step and runs the
requested tools. **The model proxy builds each model request from saved task
records,** so the agent loop can't present other text as a message from you or
change earlier messages. Requests to send email, release content or create
schedules and subtasks are accepted only if they match a tool call the model
made. A program in the workspace can't make them directly or create approval
cards, although it can still feed the model false tool results. Within a section
of a conversation, the proxy only adds content. It returns the provider's
earlier replies, including hidden reasoning, unchanged, because several
providers require this. The model runs at the chosen provider, or locally. No
host service is part of the agent.

## Host services

This is the target design. Version 0.1 combines some of these services, as
explained [below](#what-01-will-and-will-not-guarantee).

| Service | Responsibility |
| --- | --- |
| **guard** | Makes decisions, stores approvals, grants and the state of each workspace, verifies device signatures and is the only writer of the activity log. It doesn't terminate TLS or parse HTTP. |
| **vault** | Stores encrypted credentials. It checks the caller, the type of credential, the connection and its settings, then asks the guard for permission. Connectors can read only their own credentials, and the model proxy can read only model and search keys. The network proxy, the guard and workspaces can't read any. |
| **core** | Schedules tasks, stores conversations, shared files and memory, and asks the launcher to start and stop workspaces. It can't read workspace files directly. |
| **workspace launcher** | A small, separate program that needs some root privileges. It runs only when needed and accepts a fixed set of requests to manage workspaces. It can't be given commands, file paths, accounts or permissions. It doesn't use the network or process web pages, emails or model output. |
| **model proxy** | Builds model requests from saved task records, adds the model key, translates between provider APIs, applies budgets and checks outside content for prompt injection when needed. In private workspaces, it allows only approved models and blocks provider features that can reach the internet. |
| **network proxy** | Connects open workspaces to the public internet after checking the workspace, its state and the destination. It doesn't decrypt HTTPS or parse web pages. |
| **connectors** | Run as one process per connection, such as a mailbox. Custom HTTP services will use them too, starting in 0.3. They can use a credential only with the hosts set when it was added. |
| **gate** | Serves the console API and passes signed actions to the guard. |
| **web** | Planned for 0.2. Delivers the console's code so that the gate can't change it; see [below](#planned-for-02-protecting-the-console). |
| **broker** | Will run the browser used for signed-in websites, in its own container. Planned for 0.2, after we redesign it to follow the data rules below. |

The main rule behind this split is that **code that parses untrusted data should
not share a process with code that makes approval decisions or stores all the
credentials.** The guard, the vault and the workspace launcher must stay small.
If a feature can live somewhere else, it should.

## How an approval works

Suppose you ask the agent to reply to an email:

1. The agent asks to send a message with specific recipients, text and
   attachments.
2. The guard classifies this as an outgoing message. If no existing grant covers
   it, the guard stores the exact content and calculates its fingerprint.
3. The agent is told that the message is waiting for approval. It can continue
   other work or wait without calling the model. You can continue the
   conversation.
4. The console shows a card built from the stored content. Recipients, including
   Bcc, and attachments are never collapsed. The agent's explanation appears
   separately and is marked as unverified.
5. If you approve, your device signs a hash of the card's contents, your
   decision and a one-time challenge. The guard verifies the signature and
   accepts it only once. This approves only this message. Choosing not to be
   asked again is a separate signed action, offered after you approve.
6. The guard checks the fingerprint again and gives the **stored** content
   directly to the mail connector. The agent doesn't submit it again and can't
   change it. The connector tries to send it straight away. If sending can't
   start, the message is cancelled and needs a new approval. **It won't be sent
   automatically later.**

If a message may have been sent but the result is unclear, Tovrel will report
that and won't send it again automatically.

Approval cards don't expire after an arbitrary time. They show when they were
created, and are withdrawn if, for example, the task is stopped or deleted, or
the connection is disabled. Cards from the same task are grouped together. You
are notified once for each type of card until you look at them.

Drafts are saved in Tovrel by default. Saving one to your mailbox always needs
approval, and drafts can't include attachments in 0.1. If you send a draft from
your own email app, **it doesn't go through a Tovrel approval card.**

Reading works differently, so that mailbox content doesn't pass through the
guard. The workspace must first be private, as explained
[below](#network-access-and-private-data). The guard issues a single-use permit
tied to the exact request. The connector checks the permit with the guard, then
returns the result directly to the service that made the request. There is no
fixed daily limit on reading. A limit would only slow down a leak, while
getting in the way of normal work.

### Permission to act without asking again

There will be two kinds of permission, called grants. Neither is enabled by
default, and each one needs its own device signature.

- **Replying:** After receiving a valid new email from a particular address, the
  agent can automatically reply once, only to that address and without
  attachments. **Only the task created for that email can send the reply.** If
  you ask for a reply in a normal conversation, you need to approve it. It can't
  use a different `Reply-To` address. It also can't send another automatic reply
  to that address until you have viewed the previous one. Automated emails and
  mailing lists never qualify. Neither do emails that the receiving mail server
  couldn't verify, emails whose bounce address differs from the sender, or
  emails that aren't addressed to you directly. Replies to those need your
  approval.
- **Organising:** You choose the account, the conditions and reversible actions,
  such as archiving. Processing more emails within the same conditions doesn't
  need more approvals. If the permission is only for one task, it doesn't
  include emails that arrive later. Moving email to the trash needs a separate
  permission.

The sender shown in an email can be forged. **A forged email can't redirect an
automatic reply, but it can cause the agent to send something inappropriate to
the real contact.**

**By default, an automatic reply can use only the email that triggered it.** It
can also use content already allowed in open tasks and your language and tone
settings. Otherwise, an approved contact who is malicious, or whose account has
been taken over, could use a reply to get information from other emails. Other
private content includes:

- Other emails, including search results and emails in the same conversation.
- Private files, memories and instructions.
- Anything you send to the task.
- Results from private subtasks.

Email headers can be forged, so they can't be used to treat another email as
part of the one that triggered the task. The guard records that other private
content will be used **before** providing it. After that, replies need approval.
If a reply has already been saved, content read later can't change it. The
approval card says that the task accessed other private content, **but can't
tell whether the reply uses it.** A new email's task doesn't automatically load
private memories or instructions other than language and tone when this default
applies.

When giving permission, you can choose to allow other private content. **This
means one automatic reply could reveal it to a malicious or compromised
contact.** The wider permission applies only to emails received afterwards.
Automatic replies could still be wrong. These limits don't protect against model
providers, side channels between workspaces or a compromised "everything else"
process.

Outside content is recorded before the agent receives it, and grants are paused
in the current workspace. This covers every tool result, including the output of
commands and files you upload, because a web page fetched by a command is just
command output. **If a task can't use any grants, the content isn't checked
right away.** Checks start when a running task may use a grant, or when a task
asks for a new one, so they can run while you review the request. A new
long-term grant doesn't start checks for every old task. You can choose to check
all new content right away. Grants are available again only after every pending
prompt-injection check finishes without finding a problem. Some providers don't
show the text of their search results, so it can't be checked. Grants stay
paused, but you can still approve actions one at a time. Before a task is
deleted, Tovrel finishes any checks that shared files or other tasks still
depend on. If you skip them, that content is marked as unable to be checked. If
a check fails, they stay paused but the task can continue. If an injection is
suspected, they stay paused until you confirm with a device signature that it
was a false alarm. You can do the same if a check keeps failing. **This check
never changes network access, and finding no problem doesn't prove that content
is safe.**

When content is shared with another workspace, **the checks that its source
depended on go with it, even if they haven't finished.** If one of them later
finds a problem, every workspace that depends on it loses its grants. Otherwise,
an agent could rewrite malicious content and share it before the original check
finished. In a small model, we tried 90 possible orders of events. Copying only
confirmed warnings left a gap in 30 of them. Linking these checks left none. The
model can't show how well a real checker would work.

### Custom HTTP services

Support for custom HTTP services is planned for 0.3. A separate connector will
use each real credential and send it only to the hosts you approved. Private
workspaces will send requests through a fixed local address and the host
interface, not through the network proxy. This doesn't require decrypting HTTPS,
but **tools that can't change their service address may not work.** The host
interface will still see requests and responses. If compromised, it could invent
read requests that the rules allow. For writes, the guard will store the request
and the connector will send that stored version.

## Tasks and workspaces

- **Each task has its own workspace.** This includes conversations, subtasks,
  each run of a scheduled task and each new email that needs work. Workspaces
  have separate containers, files and sockets. Shared files and memory are
  managed by the host.
- The host identifies a workspace by **the socket that received the request**,
  then checks a random ID created when its container started. There is no token
  that another workspace can copy. Every start uses a new socket directory. The
  old container must have stopped completely before a new one starts, because
  both could change the same files.
- **The host keeps workspace files, not idle containers.** A container with no
  background programs can be removed and created again later. Installed packages
  and tool settings must be stored with the workspace files. The console shows
  how much space is used, and you choose how long to keep the files.
- If the core restarts, it will reconnect to running containers only if tests
  show that this is reliable and safe. Otherwise, it will stop them and continue
  from saved progress.
- **Each workspace uses its own host user IDs.** They don't belong to any Tovrel
  service and are never reused. Code that escapes from gVisor therefore doesn't
  automatically get a service's permissions. **It could still attack the host
  kernel.** The host also checks the connecting user ID, so using another
  workspace's socket isn't enough. gVisor normally switches to the program's
  user ID before connecting. If it can't switch, it only logs a warning. Tests
  must choose one correct ID for each supported gVisor version, so this failure
  is detected.
- **Only one container can run in a workspace.** A supervisor takes an exclusive
  lock, checks that no processes from earlier containers remain, then starts the
  new one itself. If it finds other processes, it keeps the lock and checks
  again for a limited time, so duplicate requests don't make a normal start
  fail. In a small local model, checking only systemd's status, checking
  processes without a lock, or handing the start to systemd after locking could
  all start two containers. The chosen method didn't. **The model didn't run
  systemd or gVisor.**
- **gVisor is required.** If it can't run, Tovrel refuses to start workspaces
  instead of using a normal container. On Ubuntu 24.04, AppArmor may block the
  user namespace that gVisor needs. Any AppArmor rule we provide must apply only
  to Tovrel's fixed gVisor files. It must not turn off the system's other limits
  or let other users use these files to get around them. If this happens after
  installation, the console, task records and shared files still work, and you
  can export workspace files.
- **Workspaces use disk space reserved during installation.** You choose how
  much. This helps stop them from using the space Tovrel needs. Other programs
  can't use the reserved space, and making it smaller later will require moving
  the data.
- Reserving space in a file isn't enough. Creating an XFS filesystem, running
  `fstrim` or some requests to write zeros can return that space to the host. We
  need to block each of these and keep checking how much space the file uses.
  **If tests show that we can't, only a separate partition will be supported.**
- Each running workspace has its own memory limit, and swap use is limited.
  Background tasks aren't stopped first by default. In a small model using
  Linux's formula, separate limits stopped the wrong task less often, but still
  did so once. **Real tasks may behave differently and need to be tested.**
- Each workspace keeps the system image it was created with until you choose to
  change it. This uses more disk space, but updates won't unexpectedly break
  installed packages. The system files are read-only, so `apt` can't be used.
- **Tasks can run in parallel.** There is no fixed number of tasks. When
  resources run low, new tasks wait. The console explains why and lets you
  change the order.
- **Long tasks have no system-wide limit on total time or number of steps.**
  They run until they finish, you stop them, they reach a budget or deadline you
  set, or they need your help. Their progress is saved along the way. If the
  agent keeps repeating the same steps and nothing new happens, it is first told
  to try something else. If that doesn't help, the task pauses and asks you.
  Changing code and running the same tests again still counts as new work.
  Failed commands are compared without their output text, because test output
  often includes timings. Some loops may be missed, so you can also set a budget
  for each task.
- **Background programs can keep running after the agent loop stops.** Waiting
  for a program, a time, available resources or you doesn't call the model.
  After a host restart, programs aren't started again automatically, because
  they may already have made changes. If a command takes longer than the agent
  wants to wait, it keeps running.
- The agent can split work into subtasks, but this can't increase its access or
  the overall budget. An open task can create open subtasks. The rules for
  private tasks are below.
- **You set the overall budget.** Paid models can't be used until you do. During
  setup, you also choose whether to set separate limits for each task and for
  background work. The estimated cost is reserved before each model call. Costs
  are reserved at the highest price tier a request could reach. Agents working
  in parallel share the remaining budget according to what each request needs.
  If it is temporarily reserved, they wait for other requests to finish. When
  the budget runs low, the conversation is summarized first, but only if that
  lets the task continue. This can lose detail, and you can turn it off. The
  estimate can be wrong, so also set a spending limit with your provider.
- **You must confirm the full settings whenever a repeating scheduled task is
  created or changed.** Background tasks can suggest a schedule, but can't
  enable it.
- Stopping a task also stops its subtasks and background programs by default.
  It cancels external actions that haven't started, even if you approved them,
  and withdraws the cards that are still waiting. Actions that have already
  started may still finish.
- **Each entry's source comes from the host interface that received it.** The
  agent can't label its own text as a message from you or the host. A
  compromised "everything else" process can still forge these entries.
- The host never reads or writes directly in a workspace. Files are uploaded and
  downloaded by a program inside it.
- Each new email the agent needs to handle gets a separate private workspace.
  Email headers that link messages together can be forged, so they can't be used
  to put an email into an existing task.
- The search index for conversations needs its own secure deletion setting. In a
  local SQLite test, deleted text stayed in the index even with SQLite's main
  secure deletion setting turned on. The FTS5 setting needs SQLite 3.42.0 or
  later, but Debian 12 includes 3.40.1. Tovrel will therefore include its own
  version of SQLite and check it at startup. Deleting a task won't delete sent
  email or copies held elsewhere, such as in backups or by the model provider.

## Network access and private data

Our first design let all tasks share one computer, then used daily web limits to
reduce leaks. The numbers had no solid basis. They could interrupt normal
research and coding without preventing small leaks. The new design uses separate
workspaces and controls **where data can go**:

```text
open  ------>  switching  ------>  private
```

This only goes one way. For more internet access later, the agent needs a new
open workspace.

| | Open | Switching | Private |
| --- | --- | --- | --- |
| Direct internet access | Yes, through the network proxy | No | No |
| Connected accounts, private files and private memory | No | No | Yes, subject to approvals and other rules |
| Model provider features that can reach the internet | Allowed if supported | No | No |

The console always shows the current state. **When you attach a file in an open
task, you choose whether to use it there or move the task to private.** There is
no default. Files attached to private tasks are private. New conversations are
open by default, but you can choose private before you start or change the
default. **Anything you type in an open task may be sent to the internet.**

### Moving to private

When a task needs private data, the guard first saves its state as "switching"
and blocks new connections and private data. The network proxy, model proxy and
core then close every outbound channel and wait for all related handlers to
finish. DNS lookups count too. The network proxy also removes the workspace's
socket. The model proxy discards every conversation, response, file, cache and
container ID held by the provider. Background work already running at a provider
may not stop, but later requests can't connect to it. The workspace becomes
private only after all three confirm this and the guard saves the new state. If
any step fails, the workspace stays in "switching", with access to neither the
internet nor private data.

If background programs or open subtasks are still running, you decide whether to
move the current task to private, create a new private task or cancel.

We tested this approach in a small local experiment. A hostile program tried to
send a fake secret through three kinds of connection. We ran each case 10 times
per round, for three rounds. Each round had the same results:

| Method | Already connected | Still connecting | New connection |
| --- | --- | --- | --- |
| Refuse new connections | **Leaked 10/10** | **Leaked 10/10** | Leaked 0/10 |
| Also close existing connections | Leaked 0/10 | **Leaked 10/10** | Leaked 0/10 |
| Cancel all connections, check the state again and wait for every handler to finish | Leaked 0/10 | Leaked 0/10 | Leaked 0/10 |

The experiment used Python threads and local connections on Windows. **It didn't
test Rust, Linux containers, restarts, real DNS or other outbound channels.**
These need to be tested with the real system.

### Open workspaces

Open workspaces can use normal web requests, public APIs, search, Git and
package managers, including npm, pip and source packages. There is no limit on
the number of pages or packages. A browser that isn't signed in to any account
will be included in 0.1 only if tests of compatibility and resource use go well.

- An untrusted helper inside the workspace provides local HTTP and SOCKS5
  proxies. The host's network proxy accepts only fixed requests to connect to a
  host and port. It doesn't decrypt HTTPS, parse web pages or hold a certificate
  key. This means that **it can record the host, port, time and amount of data,
  but not the page address or contents.**
- Only ports 80 and 443 are allowed in 0.1. UDP, QUIC and access to services
  running in a workspace aren't supported.
- Private, loopback, cloud metadata and other special-use addresses are blocked,
  as are all addresses used by the host. These checks include IPv6 forms that
  can hide an IPv4 address. DNS is resolved on the host. The proxy connects only
  to addresses that are allowed, and refuses the connection if there are none.
  It checks the workspace again before sending data.
- **A public address can still belong to a private network.** Home devices often
  have public IPv6 addresses. Our earlier design missed this. We now block
  networks connected directly to the host, gateway addresses and the whole `/48`
  around each public IPv6 address used by the host. RIPE-690 recommends a `/48`
  for each customer, or a `/56` for homes. Schools and companies may need to add
  other internal ranges. **Tovrel can't detect them all.** It also blocks cloud
  platform addresses that look public, such as Azure's `168.63.129.16`.
- These rules may also block normal sites near a cloud server, unless the site
  has another allowed address. Root can add an exception in the host terminal
  for a public range that isn't an internal network. Special-use, host, gateway
  and cloud platform addresses can't be excepted.
- Workspaces share network resources fairly, so one can't use them all. These
  safeguards will be based on normal tasks and abuse tests. **Version 0.1 can't
  be released until these safeguards and tests are complete.** They can't
  prevent every harmful request, and your IP address could still be blocked or
  reported.
- The proxy won't require the TLS server name (SNI) to match the requested host.
  In a local test, a tunnel could still get through by using TLS. The check also
  blocked valid uses such as SSH over port 443 and encrypted client hello (ECH).

### Private workspaces

Private workspaces have no network proxy, DNS or public search. They can use the
model, connected accounts and shared private files, subject to their separate
rules.

**By default, only tested models at official addresses built into Tovrel can be
used for private tasks.** Each model from an aggregator, custom service or local
service needs your device signature. The signature used to connect the service
can also allow its models. Tovrel can't tell whether a service you allow
forwards your data or uses the web. If no allowed model is available, a task
won't start moving to private.

Model providers could also be used to reach the internet. The model proxy turns
off provider features for search, web browsing and code execution. Images and
files must be included in the request, not linked by URL. Only known, allowed
fields are sent, and requests with unknown fields are refused. New provider
features stay off until they have been checked. The request path and headers are
checked as well, and the exact model name, because some models or name suffixes
turn on web search. For official addresses, the model proxy trusts only the
public root certificates shipped with Tovrel and ignores proxy settings from the
environment, so a certificate added to the system can't be used to read these
requests. **A valid request doesn't prove that the provider isn't using the
web:** account settings may turn it on. If Tovrel sees signs of web access, it
stops using that connection and warns you, but it can't undo a leak. Every
request includes the full context and doesn't use a conversation or response
stored by the provider. For example, OpenAI's `conversation`,
`previous_response_id` and background mode aren't allowed, and `store` is set to
`false`. **This doesn't prove that the provider keeps no other data.** **The
model provider can still read everything sent to the model.**

**If a private task needs public information, you must approve the full text
that leaves it.** The card always shows everything and can't be collapsed. You
can edit the text without another model call. The guard then checks it again and
creates a new card showing the full text, which you sign. The device signature
allows that text to be used only once, to create a **new** open task. After
that, the private task can't send it messages or files, or change its priority
or budget. It can't stop it, either. If you set a budget for each task, the new
task's budget is set aside first. Without one, the tasks share the overall
budget, so changes to it could still reveal information. You can control the new
task and talk to it directly. Its results can return to the private task, but
remain untrusted. When it submits a result, the new task can't tell whether the
private task is still running. The card is withdrawn if the private task
finishes, fails or is stopped. There is no option to stop asking before content
leaves a private task.

Common tools will be included in the workspace. If a private task needs another
PyPI package, you approve a separate list of package names, version rules and
optional features. Names are changed to the standard PyPI form, because pip can
treat a name such as `demo.zip` as a file even if it doesn't exist. The card
shows the complete list. A fixed script in a new open workspace downloads and
builds them without calling the model, then returns them for offline
installation. **Package names and versions can still reveal information.** Other
types of packages use the normal approval process.

When you create a scheduled task, you can also approve a fixed public query. The
host starts it at the set time, and private tasks can't change or trigger it.

Files and memories from private workspaces stay private by default. To make one
available to open tasks, you must view its full contents and sign that exact
version. Open workspaces can't see the names or number of private items. New
memories aren't loaded automatically in other tasks until you confirm them.

### What can still leak

- You could approve content that includes private information, share it with an
  open task, or approve another action that sends it out.
- The model provider can see everything sent to it and may keep it. Its account
  settings may turn on web access without Tovrel being able to tell.
- A custom or local model service could send your data elsewhere. For example,
  Ollama can use cloud models through its local API.
- Workspaces on the same machine could communicate through changes in CPU, disk
  or memory use. Waiting times, spending and provider rate limits could also
  reveal information. We plan to measure these channels, but **we can't promise
  to remove them.** Version 0.1 won't have a setting to stop open and private
  tasks from running at the same time. Pausing an open task would still reveal
  how long the private task ran, and it would affect parallel work.
- A downloaded HTML, Office or PDF file could contact the internet when opened.
- If the network proxy, model proxy, guard, host or container isolation is
  compromised, these protections may fail.

**We don't claim that private data can't leak.** The goal is narrower: while the
host services work correctly, the agent in a private workspace can't access the
public internet directly. This doesn't cover the model provider, actions and
content you approve, or side channels between workspaces.

## What 0.1 will and will not guarantee

Version 0.1 is planned to have four long-running host processes: the **vault**,
the **guard**, the **mail connector** and **everything else**. "Everything else"
includes the gate, core and both proxies, and it also serves the console. The
**workspace launcher** is separate and runs only when needed. Each running
workspace also has a small supervisor that starts as root. Entering the
workspace's user namespace isn't enough to stop using host root: its user ID is
still 0 on the host, and it keeps its supplementary groups. It must clear those
groups and switch to the workspace's user and group IDs. Tests must check every
process and all its groups.

These are goals for 0.1. Each one needs tests before we can claim it.

| Goal | Planned for 0.1? |
| --- | --- |
| Workspaces contain no real credentials or network card, and one workspace can't access another's files | Yes |
| Code that escapes a workspace doesn't automatically get a Tovrel service account | Yes, if tests on Linux pass. This doesn't cover bugs in the host kernel or launcher |
| Workspaces can't use the disk space reserved for Tovrel | Yes, if disk tests pass |
| Open workspaces can't access known private networks or cloud platform addresses | Yes, but other internal ranges used by schools or companies must be added |
| A private workspace can't access the public internet directly | Yes, while host services work correctly. This excludes model providers, approved actions and side channels |
| When the host is working correctly, an approved email is sent exactly as stored | Yes |
| The agent can't approve its own requests | Yes |
| Content from emails, web pages or the agent can't run scripts in the console | Yes |
| A compromised "everything else" process can't read a mailbox password already stored in the vault | Yes |
| A compromised "everything else" process can't read a mailbox password while you're entering it | Only if you enter it in the host terminal. In the console: **No** |
| A compromised "everything else" process can't send private data it can read to the internet | **No** |
| A compromised "everything else" process can't send email without your approval | Only if you haven't allowed automatic replies |
| A compromised "everything else" process can't read your email | **No** |
| A compromised "everything else" process can't create a device signature **by itself** | Yes |
| A compromised "everything else" process can't trick you into approving something | **No** |
| A compromised "everything else" process can't read conversations or the model key | **No** |

The vault releases a stored mailbox password only to the mail connector, and the
connector sends only what the guard hands it. This has three important limits:

- **Reading email doesn't need approval.** A compromised "everything else"
  process can ask the connector for your email without knowing the password,
  read the whole mailbox and send it to the internet. There is no daily limit,
  because it would only slow the leak down. The connector hides login and
  password-reset emails, but may not recognise all of them, and may hide some
  ordinary automated emails. Splitting up the services in 0.2 won't fully
  protect your email: a compromised model proxy could still request and see it.
- **Standing permissions can be misused.** If you allow automatic replies to an
  address, a compromised process can reply once after each valid new email from
  that address. It can include any private content it can read, use the reply
  permission from any task and falsely report that you viewed the previous
  reply. **It can't change the recipient or add attachments.** If you allow
  email to be organised automatically, it can do so only within the approved
  conditions. The console will explain these risks before you give either
  permission.
- **In the console, you enter the password on a page served by that process.**
  If it's already compromised, it can read the password as you type. You can
  avoid this by entering the password in the host terminal. We plan to fix the
  console in 0.2.

To send any other email, it would need you to sign an approval.

### The main gap in 0.1

A compromised "everything else" process could trick you into signing an
approval, because in 0.1 it also serves the console's code. It can serve a
modified console. The next time you open it, the modified page could show false
content and use the device key in your browser to sign an approval. Making the
key non-exportable would prevent it from being copied, but not from being
misused by the page.

Device signatures therefore stop that process from forging an approval without
your browser, and they protect against simpler bugs, such as a missing
permission check in the API. **They don't protect you from a malicious console
page.**

### Protecting the console from hostile content

The more likely attack is simpler: an email or web page containing a script that
runs in the console and uses your device key. Version 0.1 is planned to prevent
this as follows:

- The console uses a strict content security policy, with no inline scripts.
- Content from emails, web pages and the agent is shown as plain text, never as
  HTML.
- Attachments such as HTML, SVG and PDF files are never opened inside the
  console's origin.
- The console doesn't use cookies for authentication.

### Planned for 0.2: protecting the console

In 0.2, we plan to stop a compromised gate from changing the console or what it
shows as verified:

- The console's code will be delivered by a small separate service, not by the
  gate.
- The guard will sign what the console shows as verified, and the console will
  check that signature first. Actions will be shown as complete only after the
  guard returns a signed receipt.
- New passwords will be encrypted in the browser and tied to the account and
  host that the guard signed, so that they can't be reused elsewhere.

We tested two possible layouts on one Chromium-based browser (Edge 158), using a
harmless local mock-up with a hostile gate:

| Layout | Could the gate use the device key? | Could it replace the console's home page? |
| --- | --- | --- |
| Same origin, with the gate under `/api` and nothing filtering its responses | **Yes** | **Yes**, by installing a service worker |
| Console and gate on different origins | No | No |
| Same origin, with a small trusted front that makes the gate's responses inert | No | No |

These were small tests of browser behaviour, not of Tovrel itself. Firefox,
Safari, phones and the server setup haven't been tested, and we haven't chosen
between the last two layouts.

Even then, the HTTPS endpoint has to be trusted. **If a third party ends the
HTTPS connection, it can replace the console.** Including the console in the
desktop app, also planned for 0.2, would remove the need to download its code
through that connection.

### Limits that apply to every version

- If the host is compromised, none of these protections hold.
- **A serious bug in the workspace launcher could affect the whole host,**
  because it needs some root privileges. It is designed to be small and to
  accept only fixed requests. Its code must be a priority in the external
  security review.
- gVisor doesn't protect against bugs in the host kernel or most hardware side
  channels.
- If the guard is compromised, it can approve anything. If the vault is
  compromised, it can expose every credential.
- The model provider can read anything included in model requests.
- Data can still leak in the ways listed under [What can still
  leak](#what-can-still-leak).
- Encrypting stored credentials doesn't protect them from someone with root
  access, or control of the whole machine. On a machine without a TPM 2.0 chip,
  a copy of the whole disk also contains the key needed to decrypt them. Even
  with a TPM, a virtual machine's TPM state may be copied along with its disk.
- Deleting a credential removes it from current database files, but copies may
  remain in disk snapshots or on the drive. Always revoke it with the service
  provider too.
- Backups won't include stored credentials or browser logins, so you'll need to
  enter passwords and sign in to websites again after restoring one. They do
  contain private data, including conversations, email the agent has read,
  memory, shared files and workspace files. **Backups made by 0.1 won't be
  encrypted.** They will stay on the host, where only root can read them, and
  won't be downloadable from the console. Deleting something from Tovrel won't
  remove it from older backups.
- A browser may delete its saved pairing information. Safari may do this after
  seven days of use without any interaction with the site. Without that
  information, a new pairing link can't be checked against the host you paired
  with before. **Only use links shown in the host terminal, or on a device that
  you have already paired.**
- Too many approval requests can lead people to approve without reading. Related
  cards are grouped, and more work within the same approved scope must not need
  more approvals. We still need to test whether releasing content from private
  tasks interrupts people too often.

## Remote access

Version 0.1 won't include a relay. Browsers require a secure origin for some of
the features we need, so you will have three options:

| Option | Trade-off |
| --- | --- |
| **Tailscale with HTTPS** | Phones usually allow only one active VPN at a time. Machine names appear in public certificate logs. |
| **Your own domain, with a reverse proxy or tunnel** | This can expose the gate to the internet. Any service that ends the HTTPS connection can read console traffic **and replace the console**, so it has to be trusted. Setup will say so when that service is a third party. |
| **SSH port forwarding** | This is intended for using the console on a computer, not on a phone. Another app on your computer that later uses the same local port would share the console's origin, so the port must not be reused. |

## Open questions

We plan to test these before building on them:

1. Can the workspace launcher, systemd and gVisor reliably use separate user
   IDs, host sockets and resource limits on common Linux systems, including
   ARM64? If not, can a dedicated account running rootless Podman do this
   safely? **Rootless Podman's default settings aren't safe here:** containers
   have the same host privileges as the user that starts them. How many systems
   can't run gVisor? On Ubuntu 24.04, can an AppArmor rule allow only Tovrel's
   gVisor?
2. How many real tasks can run in parallel on different machines, including one
   with 2 CPU cores and 4 GB of memory? Can users still stop tasks when
   resources run out?
3. Do the moves from open to private work reliably in Rust on Linux, including
   during restarts and with every outbound channel?
4. After the core restarts, can it safely reconnect to running workspaces by
   recreating their sockets or having systemd keep them open? How can it confirm
   that a workspace has stopped if a process won't exit? Can the reserved disk
   space reliably protect Tovrel's data if it uses a file instead of a
   partition? When memory runs out, which limits stop the wrong task least
   often?
5. Do common tools work with the network proxy? Can a browser without account
   logins run well enough inside gVisor?
6. How much information can leak through shared resources and provider rate
   limits? Can a new open task use timing to tell whether its private parent is
   still running?
7. Do the network rules identify private networks correctly on home, company,
   VPN and cloud networks? Which normal sites do they block?
8. Do tasks that combine private and public information need too many approvals?
   Are automatic replies still useful when they can use only the email that
   triggered them? Do users understand the risk of allowing more?
9. Can phones install the console, receive notifications and sign approvals with
   each remote-access option?
10. For 0.2: which console layout holds up in Firefox, Safari and on phones, and
   with each remote-access option? On Linux, can we stop a compromised gate from
   taking over the console service's socket or port, or changing the HTTPS
   proxy's settings?
11. Before browsing signed-in websites in 0.2: how should the browser follow the
    new data rules? Can its actions be approved without too many prompts, and
    without breaking real websites?

If you can answer one of these, or see a problem we've missed, please open an
issue. If it describes a vulnerability in released code, follow
[SECURITY.md](SECURITY.md) instead.

## Planned repository layout

None of these directories exist yet. Product code will mainly use Rust and
TypeScript. The host services and agent loop will both be written in Rust but
built as separate programs. **The agent loop is still untrusted.** It can share
protocol types with the host services, but can't depend on their code. Python
will be available in workspaces for code the agent writes.

```text
crates/       Rust: host services, launcher, agent loop and shared protocol
prompts/      Prompts and tool descriptions used by the model proxy
console/      Web console (TypeScript)
packages/     Code shared by the console and future apps
images/       Container images
profiles/     Built-in service definitions
spec/         File formats for service definitions and skills
tests/        Adversarial, capability and end-to-end tests
deploy/       Installer and systemd units
```
