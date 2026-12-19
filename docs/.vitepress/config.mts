import { defineConfig } from "vitepress";

const repository = "https://github.com/akingscote/straightjacket";

export default defineConfig({
  title: "Straightjacket",
  description:
    "An experimental infrastructure-level sandbox harness for containerised AI workloads.",
  base: "/straightjacket/",
  lang: "en-GB",
  appearance: "dark",
  lastUpdated: false,
  head: [
    [
      "link",
      {
        rel: "icon",
        type: "image/svg+xml",
        href: "/straightjacket/straightjacket.svg",
      },
    ],
    ["meta", { name: "theme-color", content: "#0b1219" }],
    [
      "meta",
      {
        property: "og:title",
        content: "Straightjacket — isolate, observe, control",
      },
    ],
    ["meta", { property: "og:type", content: "website" }],
    [
      "meta",
      {
        property: "og:url",
        content: "https://akingscote.github.io/straightjacket/",
      },
    ],
    [
      "meta",
      {
        property: "og:image",
        content:
          "https://akingscote.github.io/straightjacket/straightjacket.svg",
      },
    ],
  ],
  sitemap: { hostname: "https://akingscote.github.io/straightjacket/" },
  themeConfig: {
    logo: { src: "/straightjacket.svg", alt: "Straightjacket logo" },
    siteTitle: "Straightjacket",
    search: { provider: "local" },
    nav: [
      { text: "Documentation", link: "/deployment" },
      {
        text: "Project story",
        link: "https://akingscote.co.uk/posts/project-straightjacket/",
      },
      { text: "Demo", link: "https://youtu.be/amCNTfqXc8A" },
    ],
    socialLinks: [{ icon: "github", link: repository }],
    sidebar: [
      {
        text: "OVERVIEW",
        items: [
          { text: "What is Straightjacket?", link: "/" },
          { text: "Architecture", link: "/architecture" },
          { text: "Scope and limitations", link: "/limitations" },
        ],
      },
      {
        text: "GET STARTED",
        items: [
          { text: "Deploy the lab", link: "/deployment" },
          { text: "CLI and local apps", link: "/usage" },
          { text: "Operations and cleanup", link: "/operations" },
        ],
      },
      {
        text: "CAPABILITIES",
        items: [
          { text: "Workload isolation", link: "/workload-sandbox" },
          { text: "Telemetry", link: "/telemetry" },
          { text: "Create a subscriber", link: "/subscribers" },
          { text: "Network collection", link: "/network-telemetry" },
          { text: "Pause and snapshots", link: "/sandbox-controller" },
          { text: "Credential injection", link: "/transparent-credentials" },
          { text: "Certificates and trust", link: "/pki-csi" },
        ],
      },
      {
        text: "PROJECT",
        items: [
          { text: "Technical reference", link: "/reference" },
          { text: "Development and publishing", link: "/development" },
          { text: "Roadmap", link: "/roadmap" },
          { text: "License and attribution", link: "/license" },
        ],
      },
    ],
    outline: { level: [2, 3], label: "ON THIS PAGE" },
    editLink: {
      pattern: `${repository}/edit/main/docs/:path`,
      text: "Edit this page on GitHub",
    },
    footer: {
      message:
        'Open source under Apache-2.0. <a href="/straightjacket/license.html">Keep the attribution.</a>',
      copyright: "Copyright © 2025–2026 Ashley Kingscote",
    },
  },
});
