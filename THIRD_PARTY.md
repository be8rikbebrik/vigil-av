# Third-party notices

## Detection data and model provenance

Vigil builds and signs the combined index and trains its own local classifier. Source names identify contributors and do not imply endorsement. Release packages contain copies of the applicable licenses under `rules/`.

### EMBER2024

The classifier uses numerical feature records from [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024/tree/3d23efef7c0f0b702c5024400cfff4c3744a3832). See [feature definitions](https://github.com/FutureComputing4AI/EMBER2024) and [Apache License 2.0](docs/EMBER-LICENSE.txt). Credit goes to Robert J. Joyce, Gideon Miller, Phil Roth, Richard Zak, Elliott Zaresky-Williams, Hyrum Anderson, Edward Raff and James Holt for *EMBER2024 — A Benchmark Dataset for Holistic Evaluation of Malware Classifiers*, KDD 2025.

Changes include filtering and deduplication, training a new tree ensemble, and extracting 151,976 SHA-256 indicators with family labels from the training records. Raw training data, executable samples and third-party models are excluded. [LightGBM](https://github.com/microsoft/LightGBM) (MIT) is a training dependency. The runtime reads the fitted trees with its own C# evaluator.

### ESET

The database includes 6,136 deduplicated SHA-256 records from the [ESET malware indicators project](https://github.com/eset/malware-ioc/tree/b32ec0c4fba9c45421d72749fe09ae8b703d318f). The builder extracts the first digest field from each valid `samples.sha256` line and associates it with its source directory. See the [BSD 2-Clause notice and disclaimer](docs/ESET-LICENSE.txt).

### LOLDrivers

Vigil includes two unmodified lists of SHA-256 indicators from [LOLDrivers](https://github.com/magicsword-io/LOLDrivers/tree/59c904e1c3f7b6cc4bc600e96950f980a91bd8c5/detections/hashes), revision `59c904e1c3f7b6cc4bc600e96950f980a91bd8c5`.

- `samples_malicious.sha256` contains 319 entries.
- `samples_vulnerable.sha256` contains 1,918 entries.

Credit goes to the LOLDrivers authors and contributors. See [Apache License 2.0](rules/LOLDrivers-LICENSE.txt). The scanner consumes a normalized copy in the signed database. These lists cover a subset of drivers.

## Runtime components

- [YARA-X 1.25.0](https://github.com/VirusTotal/yara-x/releases/tag/v1.25.0), C API, x64 Windows. Copyright 2024 The YARA-X Authors. The [license](docs/YARA-X-LICENSE.txt) ships in the release as `YARA-X-LICENSE.txt`.
- [Microsoft.Web.WebView2 1.0.4402.50](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4402.50). The SDK's license and notice ship with the binaries. The Edge WebView2 Runtime is a separate system prerequisite.
- [Manrope](https://github.com/sharanda/manrope), Latin and Cyrillic variable WOFF2 subsets from [Fontsource 6.0.0](https://www.npmjs.com/package/@fontsource-variable/manrope/v/6.0.0), [SIL Open Font License 1.1](ui/fonts/Manrope-LICENSE.txt).

No system antivirus service is bundled or required by the scanner.
