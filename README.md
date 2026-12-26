# Digital forensics toolkit (Casefile)

A disk forensics toolkit that examines FAT images read-only, recovers deleted files, identifies disguised content, builds a timeline and maintains a tamper-evident record of every action.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-forensics-toolkit.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-forensics-toolkit.html)

![Casefile overview. 12 files, 3 deleted or carved, 14 findings, evidence unchanged, and a comparison with The Sleuth Kit and ExifTool.](docs/forensics-toolkit-1.webp)

![List of 12 files with their real types beside the details and first bytes of a document that contains macros.](docs/forensics-toolkit-2.webp)

*The type comes from the content. A photo in the list is really a ZIP archive.*

![Timeline by day that mixes dates from the disk with dates stored inside files.](docs/forensics-toolkit-3.webp)

*Dates from the disk and from inside files, in one order.*

## Problem statement

Deleting or renaming a file rarely removes the evidence. An examiner has to recover it, prove the original was never altered and document how each finding was reached.

## Objectives

- Parse FAT file systems directly from the disk image.
- Recover deleted data and state clearly when recovery is partial.
- Identify files whose content contradicts their name.
- Maintain a tamper-evident chain of custody.

## Key features

- Read-only analysis of FAT12, FAT16 and FAT32 images
- Deleted file recovery and carving of JPEG, PNG, PDF and ZIP data
- Detection of disguised types, macros, double extensions and high entropy
- Metadata extraction from photos, Office documents, PDFs and Windows programs
- Unified timeline from the file system and embedded metadata
- Chained record of actions and an examination report

## Technical architecture

1. **Seal the evidence.** The image is opened read-only and hashed before and after the examination.
2. **Read the file system.** Folders, names, dates and cluster chains are read from the FAT structures.
3. **Recover.** Deleted entries and unused space are searched for data that is still there.
4. **Examine.** Each file is identified by its content and compared with its name.
5. **Report.** Findings, a timeline and the record of actions go into one report.

**Built with:** Python, FAT12, FAT16 and FAT32, SHA-256, The Sleuth Kit, ExifTool

## Installation and usage

Python 3.12 or newer. Nothing else has to be installed.

```
# Build the sample case and open the interface
python app.py

# Examine your own FAT image and write a report
python app.py report IMAGE

# Compare with The Sleuth Kit and ExifTool, if they are installed
python tools/cross_check.py
```

On Windows, double-click `start.bat`. The interface opens at http://127.0.0.1:8103 and is not reachable from other machines. `demo/index.html` shows recorded results without running anything.

Run the tests with `python -m unittest discover -s tests`.

## Results and testing

File listings, deleted files, hashes and photo metadata match The Sleuth Kit and ExifTool. 16 automated tests.

### Case scenario

The simulated case follows a clinic USB drive containing a deleted patient list, a copy concealed in a file named as a photo, and a program disguised as an invoice. The toolkit links the deleted list to the concealed copy through identical content hashes.

### Accuracy of findings

When a deleted file has been partly overwritten, the toolkit reports a partial recovery rather than presenting mixed data as original. Because FAT does not record a time zone, the timeline states this limitation.

## Scope and limitations

- Only FAT file systems are read, not NTFS or ext4.
- The example drive is generated and small.
- It is a learning project and has not been validated for legal use.

## What I learned

- Deleted usually means unlisted. Content remains until its space is reused.
- File names and extensions are claims. Content is the evidence.
- An examiner’s own actions need the same protection as the evidence.

## Origin

A personal project. It was not made for a client, an employer or a course. All names, addresses and data in the examples are fictional.
