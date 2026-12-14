# bokralabs/arch-actions

Deterministic, zero-LLM GitHub Action for extracting **C4 Architecture Diagrams**, **AST symbols**, **HTTP routes**, **database schemas**, and **code outlines** into [`https://arch.egouda.xyz`](https://arch.egouda.xyz) on every merge to `main`.

## Quick Usage

```yaml
name: Architecture Atlas
on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  arch:
    uses: bokralabs/arch-actions/.github/workflows/publish-arch.yml@v1
    secrets:
      ARCH_URL: ${{ secrets.ARCH_URL }}
      ARCH_PUBLISH_TOKEN: ${{ secrets.ARCH_PUBLISH_TOKEN }}
```
