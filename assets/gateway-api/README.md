Gateway API standard CRDs are vendored from kubernetes-sigs/gateway-api v1.6.3,
the version documented for Cilium 1.20.4. They are installed before the Cilium
Helm release. This installs the API/controller baseline, not an exposed Gateway
or application route.

Source: https://github.com/kubernetes-sigs/gateway-api/tree/v1.6.3/config/crd/standard
License: Apache-2.0 (LICENSE in this directory).
