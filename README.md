# smd

**smd** (Steam Manifest Downloader) downloads Steam game files from a manifest archive.

## Usage

```
smd <archive.zip> [options]
```

### Options

| Flag | Description |
|------|-------------|
| `-o, --output <dir>` | Output directory (default: `./Downloads`) |
| `-f, --folder <name>` | Force the game folder name (skip auto-detection) |
| `-c, --cdn-host <url>` | Steam CDN host to use; repeatable (default: auto-discovered) |
| `-j, --jobs <n>` | Concurrent chunk downloads (default: auto) |
| `-l, --list` | Show every file path that would be written (no download) |
| `-h, --help` | Show help |
| `-v, --version` | Show version |

## Examples

```sh
# Download a game from an archive
smd 123456.zip

# Download to a specific folder
smd 123456.zip -o C:\Games

# Force the output folder name
smd 123456.zip -f "My Game"

# Preview file paths without downloading
smd 123456.zip --list

# Use a specific CDN host
smd 123456.zip -c https://cdn1.example.com -c https://cdn2.example.com

# Limit concurrent downloads
smd 123456.zip -j 4
```

## Archive Format

The archive must be a `.zip` file containing:
- One or more `.lua` files
- One or more `.manifest` files
- Optionally a `key.vdf`

## Build

Requires [Go 1.21+](https://go.dev/dl/).

```sh
go build -o smd .
```

## License

[GNU General Public License v3.0](LICENSE)
