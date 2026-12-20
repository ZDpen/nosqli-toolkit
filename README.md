# nosqli-toolkit

Python tools for exploiting **NoSQL (MongoDB) injection** in web applications,
built while working through the PortSwigger Web Security Academy NoSQL
injection labs.

Both tools perform **blind** extraction: they ask the server true/false
questions and recover data one character at a time.

> ⚠️ **Authorized use only.** These tools are for systems you own or have
> explicit written permission to test (for example, your own PortSwigger lab
> instances). Unauthorized use may be illegal.

## Layout

```
nosqli-toolkit/
├── data-extraction/      # extract a field value char-by-char ($where / JS)
│   ├── nosql_extract.py
│   └── README.md
└── unknown-fields/       # enumerate hidden fields, then extract one
    ├── nosql_unknown_fields.py
    └── README.md
```

- **data-extraction** — recover a known field (e.g. a password) from a record.
- **unknown-fields** — discover hidden field names (e.g. a password-reset
  token) and then read one of them.

## Install

```
pip install -r requirements.txt
```

## How detection works

Each tool tells a TRUE condition from a FALSE one by looking for a marker
string in the response. Before trusting any output, both tools run a sanity
check: a known-true condition must look true **and** a known-false condition
must look false. This guards against false positives, the main failure mode of
blind extraction.
