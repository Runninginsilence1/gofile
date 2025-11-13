# gofile - File Type Detection Tool

A cross-platform Go implementation of the Unix `file` command, designed to work on Windows and other operating systems.

## Features

- **Magic Number Detection**: Identifies file types by examining file signatures (magic numbers)
- **Text Encoding Detection**: Detects ASCII, UTF-8, UTF-16, and BOM markers
- **Source Code Recognition**: Identifies programming language files by extension
- **Archive & Compression**: Detects ZIP, RAR, gzip, bzip2, XZ, tar formats
- **Image Formats**: Supports JPEG, PNG, GIF, BMP, TIFF, WebP
- **Document Types**: Recognizes PDF, Microsoft Office, RTF
- **Media Files**: Identifies MP3, MP4, AVI, WAV, Ogg, FLAC
- **Executables**: Detects Windows PE, Linux ELF, macOS Mach-O binaries

## Installation

### Build from source

```bash
go build -o file.exe
```

### Install to system

```bash
go install
```

## Usage

```bash
# Check a single file
file.exe document.pdf

# Check multiple files
file.exe image.jpg video.mp4 script.py

# Check all files in current directory (PowerShell)
Get-ChildItem | ForEach-Object { file.exe $_.Name }

# Check all files in current directory (CMD)
for %f in (*) do file.exe "%f"
```

## Examples

```
$ file.exe example.jpg
example.jpg: JPEG image data

$ file.exe archive.zip
archive.zip: Zip archive data

$ file.exe script.py
script.py: Python script, UTF-8

$ file.exe document.pdf
document.pdf: PDF document

$ file.exe program.exe
program.exe: PE32 executable (Windows)

$ file.exe data.txt
data.txt: text file, ASCII
```

## Supported File Types

### Archives & Compression
- ZIP, RAR, gzip, bzip2, XZ, tar

### Images
- JPEG, PNG, GIF, BMP, TIFF, WebP

### Documents
- PDF, Microsoft Office (DOC, XLS, PPT), RTF

### Executables
- Windows PE (.exe, .dll)
- Linux ELF
- macOS Mach-O

### Media
- Audio: MP3, WAV, FLAC, Ogg, M4A
- Video: MP4, AVI, M4V

### Programming Languages
- C, C++, Go, Java, Python, JavaScript, TypeScript
- Ruby, PHP, Shell scripts, PowerShell, Batch files
- HTML, CSS, XML, JSON, YAML, Markdown, SQL

### Other
- Fonts (TrueType, OpenType, WOFF)
- SQLite databases
- Configuration files

## How It Works

1. **File System Check**: First checks if the path is a directory or symbolic link
2. **Magic Number Detection**: Reads the first 512 bytes and compares against known file signatures
3. **Text Analysis**: For text files, validates UTF-8 encoding and checks for printable characters
4. **Extension Matching**: Uses file extensions to identify specific text file types
5. **Encoding Detection**: Identifies character encoding (ASCII, UTF-8, UTF-16, BOM)

## License

MIT License
