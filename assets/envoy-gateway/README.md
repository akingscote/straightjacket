# Envoy Gateway credential-injection assets

These assets install **optional**, generic outbound HTTP credential injection.
They are not a Live/Library runtime dependency by default.

- Envoy Gateway version: `v1.10.0`
- Helm CRD source:
  `oci://docker.io/envoyproxy/gateway-crds-helm:v1.10.0`
- CRD release settings:
  Gateway API disabled, Envoy Gateway extensions enabled
- CRD chart digest:
  `sha256:475c39aad3a05e3974a29fb80cfefe882b743e45e2ec0f751790ff0cb83bfa5d`
- Main Helm chart:
  `oci://docker.io/envoyproxy/gateway-helm:v1.10.0`
- Main chart digest:
  `sha256:dcb82a14c04b426615a71d97222c7edf9f5ff58b800d241e71ac5784ae6dc7b7`
- Envoy data-plane image:
  `docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded`

`crds.yaml` was rendered with:

```sh
mise exec -- helm template sj-envoy-gateway-crds \
  oci://docker.io/envoyproxy/gateway-crds-helm \
  --version v1.10.0 \
  --set crds.gatewayAPI.enabled=false \
  --set crds.envoyGateway.enabled=true
```

It contains only the eight Envoy Gateway extension CRDs. Straightjacket keeps
ownership of its separate pinned Gateway API CRD component and its concrete
teardown dependencies. The Envoy CRD ConfigGroup must complete before the
controller Helm release. Base Gateway/Service resources must depend on that
release.

The `base.yaml` Gateway listens on internal HTTP/8080 and creates a private
ClusterIP alias. It creates no upstream Backend, HTTPRoute, credential Secret or
HTTPRouteFilter. The companion owns those five resources later after reviewed
cluster preflight. Dynamic forward proxy configuration is intentionally absent.

Envoy Gateway and these generated CRD definitions are distributed under the
Apache-2.0 licence:
<https://github.com/envoyproxy/gateway/blob/v1.10.0/LICENSE>.
