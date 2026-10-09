# Trouble Pig

A forensic analysis toolkit for browser artifacts (favicons, icons, etc.) with three surfaces:
  - CLI: `unicon` (from the oracle/unicon package)
  - Web: dropzone (the React app in the `web` directory)
  - Desktop: GTK4 application (in progress, see `host/gtk`)

## Overview

Trouble Pig is a collection of tools for analyzing browser artifacts such as favicons, icons, and other browser resources to detect steganography, malicious payloads, and origin leaks.

## Components

- **CLI (unicon)**: A command-line interface for analyzing individual files or batches of files.
  - Located in `oracle/unicon/`
  - Provides commands: `analyze`, `compare`, `hash`, `scan`, `signatures`
  - Example: `unicon analyze suspicious.ico`

- **Web Dropzone**: A React-based web interface for dragging and dropping files to analyze.
  - Located in `web/`
  - Built with Vite and React
  - Example: run `npm run dev` in the `web` directory to start the development server

- **Desktop (GTK4)**: A desktop application built with GTK4 (in progress).
  - Located in `host/gtk/` (currently empty, work in progress)

- **Engine**: The core forensic analysis library.
  - Located in `engine/`
  - Includes modules for container parsing, hashing, metadata extraction, etc.

- **Schema**: The canonical JSON schema for analysis reports (sigil/1).
  - Located in `schema/mfy-schema-seed.ts` and `engine/src/mmh3/sigil-1.json`

## Installation

1. Clone the repository (if you haven't already)
2. Install dependencies for the root monorepo (optional, but recommended for linking available packages):
   ```bash
   npm install
   ```
   Note: This will link the available workspace packages (`@mfy/codec` and `@mfy/ui`), but some dependencies (@mfy/artifacts, @mfy/forensic, @mfy/schema) may be missing as separate packages. See the "Missing Packages" section below.

3. For the web app, install its dependencies:
   ```bash
   cd web
   npm install
   ```
   You may encounter errors about missing @mfy/artifacts, @mfy/forensic, or @mfy/schema. See the "Missing Packages" section.

4. For the CLI (unicon), it is a Python package. You can run it directly without installing:
   ```bash
   cd oracle/unicon
   python -m unicon --help
   ```
   Or install it in development mode:
   ```bash
   cd oracle/unicon
   pip install -e .
   ```
   Or install the requirements from the root oracle directory:
   ```bash
   cd oracle
   pip install -r requirements.txt
   ```

## Missing Packages

The web package depends on the following npm packages that may not be present as separate workspace packages:
- `@mfy/artifacts`
- `@mfy/forensic`
- `@mfy/schema`

These may be intended to be built from the following directories:
- `@mfy/forensic`: Possibly the `engine` directory (see `engine/src/index.ts`)
- `@mfy/schema`: The `schema` directory (see `schema/mfy-schema-seed.ts`)
- `@mfy/artifacts`: Currently not present as a directory; may need to be created or obtained from another source.

To work around missing packages, you can try to create symbolic links or alias them in the web package's `node_modules` (not recommended for production) or adjust the web package's `package.json` to point to local directories using `npm link` or `file:` protocols.

For development, you can try the following (experimental):
```bash
# From the project root
# Link the engine as @mfy/forensic (if engine has a package.json, otherwise create one)
# Link the schema as @mfy/schema (if schema has a package.json, otherwise create one)
# Note: This requires each target directory to have a valid package.json.

# Example steps (adjust as needed):
# 1. Ensure engine/ has a package.json with name "@mfy/forensic"
# 2. Ensure schema/ has a package.json with name "@mfy/schema"
# 3. Then run:
#    npm link ./engine
#    npm link ./schema
#    # from the web directory
#    cd web
#    npm link @mfy/forensic
#    npm link @mfy/schema
```

Alternatively, you can modify the web/package.json to replace the wildcard versions with file paths, e.g.:
```json
"@mfy/forensic": "file:../engine",
"@mfy/schema": "file:../schema",
```
and create a minimal package.json in those directories if missing.

## Usage

### CLI (unicon)

The CLI is available as `unicon` after installing the oracle/unicon package, or you can run it directly with `python -m unicon` from the `oracle/unicon` directory.

Analyze a single file:
  ```bash
  unicon analyze path/to/file.ico
  ```

Generate an HTML report:
  ```bash
  unicon analyze path/to/file.ico --html report.html
  ```

Generate a JSON report:
  ```bash
  unicon analyze path/to/file.ico --json report.json
  ```

Extract embedded resources:
  ```bash
  unicon analyze path/to/file.ico --extract ./evidence Moodle
  ```

Compare two files:
  ```bash
  unicon compare reference.ico suspicious.ico
  ```

Batch scan multiple files:
  ```bash
  unicon scan *.{ico,png}
  ```

List known signatures:
  ```bash
  unicon signatures --list
  ```

### Web Dropzone

To run the web app in development mode (after addressing missing packages as described above):
  ```bash
  cd web
  npm run dev
  ```

Then open your browser to the URL shown (usually http://localhost:5173).

To build the web app for production:
  ```bash
  cd web
  npm run build
  ```

The built assets will be in the `web/dist` directory.

### Desktop (GTK4)

The GTK4 desktop application is currently under development. Please refer to the `host/gtk` directory for future updates.

## Debugging

### CLI Debugging

- Use the `--verbose` flag with any CLI command to see extra analyzer chatter in the terminal report.
- Use the `--quiet` flag to suppress the terminal report (useful when generating HTML/JSON reports).
- Check the exit code of the CLI to determine the severity level (0=informational/low, 1=medium/high, 2=critical).
- The CLI uses the `unicon` Python package; you can enable Python logging by setting the `UNICON_LOG_LEVEL` environment variable (if implemented) or by modifying the logging configuration in the source.

### Web App Debugging

- The web app uses Vite; you can open the browser's developer tools to inspect network requests, console logs, etc.
- When running in development mode (`npm run dev`), you have hot module replacement and source maps.

### General Debugging

- The core engine is in the `engine/` directory. You can add console logs or use a debugger (like `node --inspect`) when running the web app or CLI (if they are Node.js based). Note that the CLI is Python-based, so use Python debugging tools (like `pdb` or `breakpoint()`).
- Check the `fixtures/` directory for test files and expected outputs.
- The `scripts/` directory contains build scripts for the CLI and API (if applicable).

## Troubleshooting

- If you encounter missing dependencies for the web app, see the "Missing Packages" section above.
- For the CLI, ensure you have Python 3.8+ and the required packages (see `oracle/requirements.txt`).
- For the web app, ensure you have Node.js 18+ and npm or yarn.

## Contributing

Please feel free to submit pull requests or open issues for any bugs or feature requests.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

Thanks to the contributors and the open-source community.