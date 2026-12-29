# Third-party notices

## Detection data

Vigil includes two unmodified lists of SHA-256 indicators from [LOLDrivers](https://github.com/magicsword-io/LOLDrivers/tree/59c904e1c3f7b6cc4bc600e96950f980a91bd8c5/detections/hashes), revision `59c904e1c3f7b6cc4bc600e96950f980a91bd8c5`.

- `samples_malicious.sha256` contains 319 entries.
- `samples_vulnerable.sha256` contains 1,918 entries.

Credit goes to the LOLDrivers authors and contributors. See [Apache License 2.0](rules/LOLDrivers-LICENSE.txt). These lists cover a subset of drivers. They do not measure general malware coverage.

## Runtime components

- [YARA-X 1.25.0](https://github.com/VirusTotal/yara-x/releases/tag/v1.25.0), C API, x64 Windows. Copyright 2024 The YARA-X Authors. The [license](docs/YARA-X-LICENSE.txt) ships in the release as `YARA-X-LICENSE.txt`.
- [Microsoft.Web.WebView2 1.0.4402.50](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4402.50). The SDK's license and notice ship with the binaries. The Edge WebView2 Runtime is a separate system prerequisite.
- [Manrope](https://github.com/sharanda/manrope), Latin and Cyrillic variable WOFF2 subsets from [Fontsource 6.0.0](https://www.npmjs.com/package/@fontsource-variable/manrope/v/6.0.0), [SIL Open Font License 1.1](ui/fonts/Manrope-LICENSE.txt).

The package does not include Windows, Microsoft Defender or a third-party antimalware service.
