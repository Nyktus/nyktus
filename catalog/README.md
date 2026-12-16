# Deception catalog

This directory holds the catalog of Nyktus. It consists of **deceptions**, and a deception is a guide for an administrator:

- the **story**: what it pretends to be and what a trigger tells,
- the **guide**: what to create and where to place it, how to test it and what limits it has,
- the **ATT&CK techniques** that a trigger suggests,
- **example files**, such as a configuration file or a script, which the administrator adapts and places.

A deception is reading matter. Nothing of it is rendered, generated or stored, and nothing refers to it: the administrator creates the honeytokens and honeypots that its guide names, usually in a scenario, and places the files. The console shows the guide and offers the files for download.

Nyktus embeds the directory when it is built and validates every deception when the server starts; a deception that does not validate keeps the server from starting. `go test ./internal/catalog/...` runs the same validation.

The deceptions are licensed under CC BY-SA 4.0, with an additional permission for the example files that Nyktus serves for download; see [LICENSE](LICENSE). The permission does not cover the guides or other works made from the deceptions.

## Layout

Every deception is a directory, named after its identifier, such as `ssh-config`. It contains its definition, its guide and, if it has example files, the directory `files`, and nothing else:

```
deceptions/
  ssh-config/
    deception.json
    guide.md
    files/
      config
```

Identifiers are lowercase letters and digits, separated by single hyphens, at most 64 characters.

## `deception.json`

```json
{
  "schema_version": 4,
  "id": "ssh-config",
  "title": "...",
  "summary": "...",
  "techniques": ["T1021.004"],
  "files": [
    {"name": "config", "format": "config", "file": "config"}
  ],
  "guide": "guide.md"
}
```

Unknown members are an error. Every member is required except `files`, which may be empty or left out for a deception without example files.

| Member | Rules |
|---|---|
| `schema_version` | `4`. |
| `id` | The name of the directory. |
| `title`, `summary` | A text in English: one line, up to 100 and 500 characters. |
| `techniques` | 1 to 20 distinct identifiers of MITRE ATT&CK techniques that a trigger suggests, from the selection that Nyktus offers. The console shows them; nothing receives them. |
| `files` | Up to 20 example files, each with the `name` under which it is downloaded, a `format` and the `file` in the directory `files` that holds its content. Names are unique, also when compared in lower case, because two names that differ only in case are the same file on Windows and macOS. |
| `guide` | The Markdown file of the guide, in English. |

## Example files

A file is static text, shipped as it stands, with the line endings that its tool expects (`.gitattributes` keeps them): a PowerShell script has CRLF. It has fixed names and a fixed password, because the catalog does not know the environment of the administrator, who adapts them. A file that holds a honeytoken names it by a placeholder, which is visible on purpose and no host that resolves, so that a file that still holds one is not placed yet:

| Placeholder | Stands for |
|---|---|
| `Honeytoken-Domain` | The host name of a `dns` honeytoken. |
| `Honeytoken-URL` | The URL of a `web_url` or `web_image` honeytoken. |

Where a deception has several honeytokens of a kind, the placeholder names the honeytoken as well, such as `Honeytoken-Domain-Database`, so that no two honeytokens share a word. The guide says which honeytoken belongs to which placeholder, see [Placeholders in guides](#placeholders-in-guides). The validation rejects a guide without a placeholder, because a deception without a honeytoken detects nothing, and a deception that names a kind both with and without a name.

| Format | For |
|---|---|
| `text` | Plain text that a person reads. Downloaded as `text/plain`. |
| `markdown` | Markdown. Downloaded as `text/markdown`. |
| `html` | HTML pages and bookmark files. Downloaded as `text/html`, as an attachment that is never rendered in the console. |
| `config` | Files that a tool interprets: SSH configurations, INI files, `.netrc`, RDP connections, shortcuts, scripts. Downloaded as `application/octet-stream`. |

A file and a guide are UTF-8 of at most 256 KiB without a NUL, a control character other than a line break or a tab, and a byte order mark.

Scripts that create accounts, such as the ones of the directory, are no files: they stand in the guide as code blocks. A script that creates a real account generates its password when it runs and keeps it nowhere.

## Writing a deception

- **Nothing that reveals what a file is.** A name or a text of an example file must not contain `nyktus`, `honeytoken`, `honeypot`, `canary`, `decoy`, `deception`, a short form of a Creative Commons license or the identifier of the deception, in any case, apart from the placeholders; the validation rejects it. Guides are read by administrators and may name what the deception is.
- **Nothing distinctive that is the same everywhere.** The catalog is public, so whoever knows it can search for any line that every installation shares, such as a password. Static text must be what real files of the kind commonly contain, passwords look like the ones that real files hold, and the guide tells the administrator to adapt names and passwords to the environment before a file is placed.
- **Pocket litter says so.** A file without a placeholder is pocket litter: a deception offers it beside its lures to give the files a believable surrounding. Its text contains nothing that every installation would share, such as an IP address.
- **Only a passive callback.** A deception may only cause a DNS lookup or an HTTP request. It never runs code on the system that opens it.
- **Where a honeytoken fires.** A `web_url` fires only for a request to exactly its URL, so a tool that appends a path to a base address, such as `kubectl` or a package manager, needs a `dns` honeytoken. A `dns` honeytoken fires when the name is resolved; labels in front of it, such as `dc01.<name>`, are fine.
- **A guide in English** that follows the outline below. The catalog and the console are in English only.

## Writing guides

A guide is a how-to for an administrator who knows the basics. It does not repeat what the console shows beside it: the techniques, the example files and the note on placeholders. It documents what the reader cannot see: decisions that are the administrator's, defaults, limits, side effects, what to do when a test fails and what an intruder sees.

### Outline

Every guide has the same sections at level 2, in this order, so that a reader and a tool that reads a guide by section find the same thing in each. It has no heading of level 1, because the console shows the title.

| Section | Content |
|---|---|
| `## Story` | The result first: what the deception detects and what it relies on, in a few sentences. |
| `## Setup` | Numbered steps: create the honeytokens, adapt the files, place them, record where in the notes of the scenario. |
| `## Testing` | One block for the deception, not one for each file, with the command for each kind of honeytoken, the expected result and what to do if nothing appears. |
| `## Removing` | Optional. Only where the deception leaves traces in a system, such as accounts of the directory. |
| `## Limits` | What the deception does not detect, what an intruder can see, side effects. |

A heading of level 3 stands under Setup only in a recipe with many commands, that is, in the accounts of the directory, and in a guide that has a setup for each of several variants, such as one for each database. Elsewhere a guide has no level 3. A heading stands once in a guide.

The console renders headings, paragraphs, lists, code blocks, quotations, code, emphasis and links to `http` and `https`. It has no tables and no list inside an item, which it runs into the text of the item, so a guide uses a list where it would use a table and a numbered step for each part of a step. A test rejects both.

A test limits the length of a guide in lines, by group: the directory, the guides with variants and the rest. A limit stands just above the longest guide of its group, so that a guide that grows has to say why.

### Placeholders in guides

A placeholder stands in code. Where a deception has several honeytokens of a kind, the guide lists which placeholder belongs to which honeytoken, with a suggested name of the honeytoken in quotation marks, and the file that holds it. A test checks that every named placeholder of a file stands in the guide and that a guide holds no other placeholder than the ones of the catalog.

The test in a guide names a command for each kind of placeholder that the deception holds: `nslookup` with the placeholder of a `dns` honeytoken and `curl` with the placeholder of a `web_url` or `web_image` honeytoken. The accounts of the directory test with a real call instead. The administrator replaces the placeholder with the value of the honeytoken, which the console shows on the page of the honeytoken and in the table of its scenario.

### Style

Guides follow the rules of the user documentation:

- Lead with the result. Active voice, imperative for steps, short sentences, the condition before the action. One term for each concept, explained on first use. No idioms and no humor.
- No "simply", "just", "easy" or "obviously". No promise of effect or invisibility, and no number about effect.
- Examples use reserved names (`example.com`, `203.0.113.0/24`) and nothing that looks like a secret.
- Say what a command prints and what to do when it fails. Write nothing that cannot be verified.
- Commands, error messages and labels of other products are not reworded.
