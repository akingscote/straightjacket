<p align="center">
  <img src="straightjacket_logo.svg" width="120" alt="Straightjacket logo">
</p>

# Straightjacket

An infrastructure-level sandbox harness for containerised AI workloads on Azure
AKS. Isolate with gVisor, inspect network traffic, collect runtime signals, and
pause or snapshot workloads without depending on a particular model or SDK.

**Experimental proof of concept. Not for production or sensitive workloads.**
Azure resources incur charges.

## Deploy

Install [mise](https://mise.jdx.dev/), Azure CLI and OpenSSL, then:

```sh
git clone https://github.com/akingscote/straightjacket.git
cd straightjacket
mise trust
mise install
mise run setup
az login
```

Follow the [deployment guide](docs/deployment.md) to register Azure prerequisites,
copy/edit `infra/Pulumi.dev.yaml.example` and initialise a **new** Pulumi stack.
For an existing lab, restore its original configuration and state instead.

```sh
mise exec -- pulumi -C infra preview --stack dev --config-file Pulumi.dev.yaml
mise exec -- pulumi -C infra up --stack dev --config-file Pulumi.dev.yaml
```

This deploys the lab, not applications or the optional processing engine.
[Connect, use and clean up](docs/deployment.md) ·
[Create a signal subscriber](docs/subscribers.md) ·
[Documentation](https://akingscote.github.io/straightjacket/)

**Blog post:** [Project Straightjacket](https://akingscote.co.uk/posts/project-straightjacket/).

## License and attribution

Open source under [Apache-2.0](LICENSE). When redistributing, retain the licence,
copyright and applicable [NOTICE](NOTICE) attribution; mark modified files.
Credit **Ashley Kingscote / Straightjacket**. The original [MIT notice](LICENSE-MIT)
and bundled third-party notices must also be preserved where applicable.
See [licensing](docs/license.md) for the full attribution guidance.
