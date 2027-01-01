# Contributing to Baffle

Thank you for helping improve Baffle!

## Workflow
1. Fork the repository and create a branch from `main`.
2. Make minimal, focused changes that keep dependencies minimal (Go stdlib + `gopkg.in/yaml.v3`).
3. Run the test suite and race detector before opening a PR:
   ```bash
   go test -race ./cmd/... ./internal/...
   go build ./cmd/baffle
   ```
4. Update `README.md` or `ARCHITECTURE.md` if behavior or module boundaries change.

## Licensing
By contributing, you agree that your contributions are licensed under the **Apache License 2.0**.
