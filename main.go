package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// FileSignature represents a magic number signature for file type detection
type FileSignature struct {
	offset int
	magic  []byte
	desc   string
}

var signatures = []FileSignature{
	// Archives
	{0, []byte{0x50, 0x4B, 0x03, 0x04}, "Zip archive data"},
	{0, []byte{0x50, 0x4B, 0x05, 0x06}, "Zip archive data (empty)"},
	{0, []byte{0x50, 0x4B, 0x07, 0x08}, "Zip archive data"},
	{0, []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}, "RAR archive data"},
	{0, []byte{0x1F, 0x8B}, "gzip compressed data"},
	{0, []byte{0x42, 0x5A, 0x68}, "bzip2 compressed data"},
	{0, []byte{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, "XZ compressed data"},
	{257, []byte{0x75, 0x73, 0x74, 0x61, 0x72}, "POSIX tar archive"},

	// Images
	{0, []byte{0xFF, 0xD8, 0xFF}, "JPEG image data"},
	{0, []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, "PNG image data"},
	{0, []byte{0x47, 0x49, 0x46, 0x38, 0x37, 0x61}, "GIF image data, version 87a"},
	{0, []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61}, "GIF image data, version 89a"},
	{0, []byte{0x42, 0x4D}, "BMP image data"},
	{0, []byte{0x49, 0x49, 0x2A, 0x00}, "TIFF image data, little-endian"},
	{0, []byte{0x4D, 0x4D, 0x00, 0x2A}, "TIFF image data, big-endian"},
	{0, []byte{0x52, 0x49, 0x46, 0x46}, "RIFF data"}, // Could be WebP, AVI, WAV
	{8, []byte{0x57, 0x45, 0x42, 0x50}, "WebP image data"},

	// Documents
	{0, []byte{0x25, 0x50, 0x44, 0x46}, "PDF document"},
	{0, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, "Microsoft Office document"},
	{0, []byte{0x7B, 0x5C, 0x72, 0x74, 0x66}, "Rich Text Format data"},

	// Executables
	{0, []byte{0x4D, 0x5A}, "PE32 executable (Windows)"},
	{0, []byte{0x7F, 0x45, 0x4C, 0x46}, "ELF executable"},
	{0, []byte{0xCE, 0xFA, 0xED, 0xFE}, "Mach-O executable (32-bit)"},
	{0, []byte{0xCF, 0xFA, 0xED, 0xFE}, "Mach-O executable (64-bit)"},
	{0, []byte{0xCA, 0xFE, 0xBA, 0xBE}, "Mach-O universal binary"},

	// Media
	{0, []byte{0x49, 0x44, 0x33}, "MP3 audio (ID3)"},
	{0, []byte{0xFF, 0xFB}, "MP3 audio"},
	{0, []byte{0xFF, 0xF3}, "MP3 audio"},
	{0, []byte{0xFF, 0xF2}, "MP3 audio"},
	{4, []byte{0x66, 0x74, 0x79, 0x70}, "ISO Media file (MP4/M4A/M4V)"},
	{0, []byte{0x52, 0x49, 0x46, 0x46}, "RIFF (AVI/WAV)"},
	{8, []byte{0x41, 0x56, 0x49, 0x20}, "AVI video"},
	{8, []byte{0x57, 0x41, 0x56, 0x45}, "WAV audio"},
	{0, []byte{0x4F, 0x67, 0x67, 0x53}, "Ogg data"},
	{0, []byte{0x66, 0x4C, 0x61, 0x43}, "FLAC audio"},

	// Programming/Scripts
	{0, []byte{0x23, 0x21}, "script text executable"}, // Shebang

	// Fonts
	{0, []byte{0x00, 0x01, 0x00, 0x00, 0x00}, "TrueType font"},
	{0, []byte{0x4F, 0x54, 0x54, 0x4F}, "OpenType font"},
	{0, []byte{0x77, 0x4F, 0x46, 0x46}, "Web Open Font Format"},

	// Database
	{0, []byte{0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33}, "SQLite 3.x database"},

	// Other
	{0, []byte{0x1F, 0x9D}, "compress'd data"},
	{0, []byte{0x1F, 0xA0}, "compress'd data"},
}

func detectFileType(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}

	// Check if it's a directory
	if info.IsDir() {
		return "directory", nil
	}

	// Check if it's a symbolic link
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return "symbolic link", nil
		}
		return fmt.Sprintf("symbolic link to %s", target), nil
	}

	// Check if file is empty
	if info.Size() == 0 {
		return "empty", nil
	}

	// Open file and read header
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// Read first 512 bytes for analysis
	buffer := make([]byte, 512)
	n, err := file.Read(buffer)
	if err != nil && err != io.EOF {
		return "", err
	}
	buffer = buffer[:n]

	// Check magic numbers
	for _, sig := range signatures {
		if sig.offset+len(sig.magic) <= len(buffer) {
			if bytes.Equal(buffer[sig.offset:sig.offset+len(sig.magic)], sig.magic) {
				// Special handling for RIFF files
				if sig.offset == 0 && bytes.Equal(sig.magic, []byte{0x52, 0x49, 0x46, 0x46}) {
					if len(buffer) >= 12 {
						if bytes.Equal(buffer[8:12], []byte{0x57, 0x45, 0x42, 0x50}) {
							return "WebP image data", nil
						} else if bytes.Equal(buffer[8:12], []byte{0x41, 0x56, 0x49, 0x20}) {
							return "AVI video", nil
						} else if bytes.Equal(buffer[8:12], []byte{0x57, 0x41, 0x56, 0x45}) {
							return "WAV audio", nil
						}
					}
					return "RIFF data", nil
				}
				return sig.desc, nil
			}
		}
	}

	// Check for text files
	if isText(buffer) {
		encoding := detectEncoding(buffer)
		ext := strings.ToLower(filepath.Ext(path))

		// Detect specific text file types by extension
		switch ext {
		case ".txt":
			return fmt.Sprintf("text file, %s", encoding), nil
		case ".html", ".htm":
			return fmt.Sprintf("HTML document, %s", encoding), nil
		case ".xml":
			return fmt.Sprintf("XML document, %s", encoding), nil
		case ".json":
			return fmt.Sprintf("JSON data, %s", encoding), nil
		case ".yaml", ".yml":
			return fmt.Sprintf("YAML document, %s", encoding), nil
		case ".md", ".markdown":
			return fmt.Sprintf("Markdown document, %s", encoding), nil
		case ".c":
			return fmt.Sprintf("C source code, %s", encoding), nil
		case ".cpp", ".cc", ".cxx":
			return fmt.Sprintf("C++ source code, %s", encoding), nil
		case ".h", ".hpp":
			return fmt.Sprintf("C/C++ header, %s", encoding), nil
		case ".go":
			return fmt.Sprintf("Go source code, %s", encoding), nil
		case ".java":
			return fmt.Sprintf("Java source code, %s", encoding), nil
		case ".py":
			return fmt.Sprintf("Python script, %s", encoding), nil
		case ".js":
			return fmt.Sprintf("JavaScript source code, %s", encoding), nil
		case ".ts":
			return fmt.Sprintf("TypeScript source code, %s", encoding), nil
		case ".rb":
			return fmt.Sprintf("Ruby script, %s", encoding), nil
		case ".php":
			return fmt.Sprintf("PHP script, %s", encoding), nil
		case ".sh", ".bash":
			return fmt.Sprintf("shell script, %s", encoding), nil
		case ".ps1":
			return fmt.Sprintf("PowerShell script, %s", encoding), nil
		case ".bat", ".cmd":
			return fmt.Sprintf("DOS batch file, %s", encoding), nil
		case ".css":
			return fmt.Sprintf("CSS stylesheet, %s", encoding), nil
		case ".sql":
			return fmt.Sprintf("SQL script, %s", encoding), nil
		case ".csv":
			return fmt.Sprintf("CSV data, %s", encoding), nil
		case ".ini", ".conf", ".cfg":
			return fmt.Sprintf("configuration file, %s", encoding), nil
		case ".log":
			return fmt.Sprintf("log file, %s", encoding), nil
		default:
			return fmt.Sprintf("text file, %s", encoding), nil
		}
	}

	// If we can't determine the type, return data
	return "data", nil
}

func isText(data []byte) bool {
	if len(data) == 0 {
		return false
	}

	// Check for null bytes (strong indicator of binary)
	if bytes.IndexByte(data, 0) != -1 {
		return false
	}

	// Check if it's valid UTF-8
	if utf8.Valid(data) {
		// Count printable characters
		printable := 0
		for _, b := range data {
			if b >= 32 && b <= 126 || b == '\t' || b == '\n' || b == '\r' {
				printable++
			} else if b > 127 {
				// Non-ASCII UTF-8 character
				printable++
			}
		}

		// If more than 85% are printable, consider it text
		if float64(printable)/float64(len(data)) > 0.85 {
			return true
		}
	}

	return false
}

func detectEncoding(data []byte) string {
	// Check for BOM
	if len(data) >= 3 {
		if bytes.Equal(data[:3], []byte{0xEF, 0xBB, 0xBF}) {
			return "UTF-8 with BOM"
		}
	}
	if len(data) >= 2 {
		if bytes.Equal(data[:2], []byte{0xFF, 0xFE}) {
			return "UTF-16LE with BOM"
		}
		if bytes.Equal(data[:2], []byte{0xFE, 0xFF}) {
			return "UTF-16BE with BOM"
		}
	}

	// Check if valid UTF-8
	if utf8.Valid(data) {
		// Check if it's ASCII
		isASCII := true
		for _, b := range data {
			if b > 127 {
				isASCII = false
				break
			}
		}
		if isASCII {
			return "ASCII"
		}
		return "UTF-8"
	}

	return "unknown encoding"
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <file1> [file2] ...\n", filepath.Base(os.Args[0]))
		os.Exit(1)
	}

	exitCode := 0
	for _, path := range os.Args[1:] {
		fileType, err := detectFileType(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			exitCode = 1
			continue
		}

		fmt.Printf("%s: %s\n", path, fileType)
	}

	os.Exit(exitCode)
}
