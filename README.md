# YARA Rules Repository

[![License](https://img.shields.io/github/license/ThreatFlux/Yara-Rules)](LICENSE)

YARA rules for detecting malware, tracking threat actors, hunting for suspicious content, and identifying known good files.

- [Directory Structure](#directory-structure)
- [How to Use](#how-to-use)
- [Naming Conventions](#naming-conventions)
- [Rule Metadata Standards](#rule-metadata-standards)
- [Contributing](#contributing)
- [License](#license)

## Directory Structure

```
Yara-Rules/
├── src/
│   ├── threat_groups/       # Rules for specific threat actors, one directory each
│   │   └── APT28/
│   ├── malware/             # Generic malware detection rules
│   │   ├── documents/
│   │   └── executables/
│   ├── hunt/                # Broad hunting rules (obfuscation, keys, dual-use tools)
│   ├── data_protection/     # Rules for leaked or sensitive data
│   ├── known_good/          # Rules for benign files (goodware)
│   │   └── operating_system/
│   └── private/             # Private file-type rules that other rules include
│       ├── archives/        # 7z, bzip2, gzip, RAR, tar, ZIP
│       ├── cad/             # DWG, DXF
│       ├── documents/       # DOC, DOCX, PDF
│       ├── email/           # EML, mbox
│       ├── executables/     # ELF, PE, Java class
│       ├── fonts/           # OTF, TTF
│       ├── images/          # BMP, GIF, ICO, JPEG, PNG, TIFF
│       ├── media/           # MP3
│       ├── vector/          # SVG
│       └── virtual_disks/   # VHD, VMDK
├── docs/syntax_issues.md    # 50 common YARA mistakes and their fixes
├── scripts/                 # Generators for the known-good Linux binary rules
├── tests/                   # File-type rule checks against generated sample files
└── Makefile                 # Tests and per-file compilation
```

Many rule files use a relative `include` to pull in the private rules they need, so keep the directory layout when you copy them elsewhere.

## How to Use

You need [YARA](https://virustotal.github.io/yara/) 4.x installed, and Python 3.8 or later to run the file-type tests (`make check` tells you whether both are there).

```bash
# Scan a file with one rule file
yara src/malware/documents/office_macro_downloader.yar /path/to/file

# Scan a directory recursively with every rule file outside src/private
find src -name '*.yar' -not -path 'src/private/*' -print0 |
  xargs -0 -I{} yara -w -r {} /path/to/directory
```

Run one rule file per `yara` call. Several files include the same private rules, so passing them together fails with `duplicated identifier`. The command above exits with an error if any rule file fails.

Check the syntax of every rule file, or compile each one to `build/`:

```bash
make test
make compile
```

`make compile` only looks at the rule file itself, so run `make clean` first after you change a rule that others include.

`make test` also scans `/usr/bin` with the known-good `/bin` rules and prints the number of matches.

Before that it runs `make test-file-types`, which needs Python 3.8 or later. It builds sample files and checks that the PDF, tar, TIFF, ICO, 7-Zip, PNG and gzip rules match the valid ones and reject the damaged ones, and that `DETECT_CommandShell_PDF_Execution` can fire.

Two of the samples are PNG files with 64 MiB and 256 MiB of image data; the others are small. The test needs about 900 MiB of memory. Allow at least 260 MiB of space in the folder for temporary files (`TMPDIR`), where it keeps one sample at a time and removes it at the end.

The `bin_binaries.yar` and `usr_bin_binaries.yar` files are generated from the ELF files in `/bin` and `/usr/bin` of one Linux system, so they match that system's package versions. To rebuild them for the machine you are on, run these from the repository root:

```bash
python3 scripts/generate_bin_rules.py
python3 scripts/generate_usr_bin_rules.py
```

## Naming Conventions

### File Names

- Use lowercase with underscores
- Include context such as threat group, malware family, or file type
- Examples:
  - `apt28_zebrocy_backdoor.yar`
  - `office_macro_downloader.yar`
  - `suspicious_powershell_commands.yar`

### Rule Names

- Use descriptive names with underscores
- Start from broad category to specific detail
- Format: `THREATACTOR_MALWARE_ROLE_IMAGETYPE_DETAIL`
- Examples:
  - `APT28_Zebrocy_Backdoor_PE`
  - `Generic_Office_Macro_Downloader`

## Rule Metadata Standards

Each YARA rule should include the following metadata:

```yar
rule Example_Rule {
    meta:
        description = "Detects example malware"
        author = "Your Name or Team"
        date = "YYYY-MM-DD"
        version = "1.0"
        reference = "URL or source"
        file_type = "PE"
    
    strings:
        // Rule strings here
    
    condition:
        // Rule condition here
}
```

Required metadata fields:
- `description` - What the rule detects
- `author` - Rule creator's name or handle
- `date` - Creation date (YYYY-MM-DD format)
- `version` - Rule version or revision number
- `reference` - Relevant URL or identifier for the threat

Optional metadata fields:
- `file_type` - Target file format (PE, PDF, ELF, etc.)
- `malware_family` - Name of the malware family
- `hash` - Sample hashes the rule was based on

Many existing rules lack some of these fields, or spell `reference` as `references`. New rules should have them all.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
