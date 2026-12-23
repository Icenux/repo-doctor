# personal-data – Personal data in files and history

**Category:** Security · **Severity:** LOW (MEDIUM in a public repo) · **Automatic fix:** no

## What the check looks for

- **Your terms** from the `my_terms` option in the global configuration (name, login, machine and server names, internal domains…) in versioned files and in added lines of the whole history (`git log --all`, within the `limits.history_timeout_s` time limit). Matching ignores case and only whole terms count (`nekdo42` is not found in `nekdo42x`); terms shorter than 3 characters are ignored. In the history it also looks for your home folder (`/home/<login>`). An occurrence that is also in the current files is not reported again from the history.
- **Absolute paths into a home folder** (`/home/<name>/…`, `/Users/<name>/…`, `C:\Users\<name>\…`) in files – they reveal the user name and the disk layout. Sample and placeholder names from guides and tests (`user`, `username`, `runner`, `ubuntu`, `foo`, `foobar`, `hello`, `someone`, numbered `user1`, `test2`, `$USER`…) are not reported; a name that looks like a real account is.
- **GPS coordinates in the EXIF** of images (`.jpg`, `.png`, `.webp`, `.tif`) – the place where the photo was taken.
- **The author in the metadata** of PDFs (`/Author`, XMP `dc:creator`, also in compressed object streams) and Office documents (`.docx`, `.xlsx`, `.pptx` – `dc:creator`, `cp:lastModifiedBy`; `.odt`, `.ods`, `.odp`). Default values of programs (`Microsoft Office User`, `Unknown`…) are not reported.

Case is ignored also for letters with diacritics, in files and in the history. A finding of your home folder from the history says “added a path into your home folder”. Different users in the same file are separate findings even if their names start with the same letter.

A term, name or path is never shown in full – only its first character (`n***`), just like e-mails. Only the global configuration knows the `my_terms` option (`~/.config/repo-doctor/config.toml`, Settings in the TUI); `.repo-doctor.toml` in a repo does not, otherwise the list would end up in git. Files are only read (images up to 256 kB from the start, PDFs up to 16 MB, Office metadata up to 1 MB), nothing is executed. At most 50 findings per repo.

## Why it matters

A name, login, the names of your own machines or servers and home paths reveal who wrote the repo and what their network and computer look like. A photo with GPS shows where you live. In a public repo it is visible right away, in a private one after the first visibility change, fork or leak – hence the lower severity.

## Steps

1. In the current files replace the term or path with a neutral value (`User`, `projects`, `git.example.ts.net`) or a variable (`$HOME`, `~`).
2. Remove the metadata: images with `exiftool -gps:all= photo.jpg` (or an export without metadata in an editor), PDFs and documents by saving them without personal data (Office: File → Info → Inspect Document).
3. An occurrence only in the history disappears only by rewriting the history (`git filter-repo --replace-text`); for a public repo assume that copies already exist.
4. Add unavoidable occurrences (your own name in `LICENSE`) to the allowlist. The finding fingerprint contains neither the term nor its hash, only its position in `my_terms` and the file path – if you reorder the terms in `my_terms`, the allowlist entries need to be renewed. For a path into a home folder the fingerprint holds the first letter of the name and the order of names with that letter in the file (`n***`, `n***#2`).
