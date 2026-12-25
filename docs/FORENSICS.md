# Forensics station: examine a disk

`docker compose run --rm lab evidence 1` creates `work/evidence-1/image.dd`, a small disk from a laptop whose owner is suspected
of taking customer data. The suspicious program in it is a harmless stand-in. Answer the six questions in `answers.csv`.

`docker compose run --rm lab tools` opens a shell with the tools you need:

| Do | Command |
|---|---|
| Record the hash first | `sha256sum image.dd` |
| Work on a copy | `cp image.dd copy.dd` |
| List files; deleted ones have a `*` | `fls -r -p copy.dd` |
| Read a file by its inode number | `icat copy.dd 12` |
| Times and size of a file | `istat copy.dd 12` |
| Find out what a file really is | `icat copy.dd 12 \| file -` |

Look at the shell history, places where programs are set to start by themselves, and files whose content does not match their
name. Then `docker compose run --rm lab grade-evidence 1`.

Finish with a one-page report: evidence and hash, tools and versions, timeline, findings, and what you could **not** establish.
