<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 02: Renderer (A2)

**Status: in progress.** The exit criteria are met for the Ignite template: closed
primitives, cloud-config serialized by serde-saphyr, Spring XML by quick-xml, claims and
conflict checks, golden snapshots, and the 47-entry injection corpus through every string
slot, with `make cloud-init-schema` in CI. parse(render(x)) recovers x for every
serializer (property tests), and the renderer has a fuzz target that runs in CI. Still open:
settings-file ingest of an uploaded file (not started), with its ADR and fuzz target. Decisions:
ADR-0004 (no string-template engine), ADR-0008 (the security core in pure crates),
ADR-0010 (the closed primitive set, and what a settings file refuses).

## Scope

Closed primitives (file, directory, unit, user, artifact), cloud-config built from
structured data, claims and conflict checks, settings-file ingest for one format.

**Size:** L (6 weeks or more, one engineer working focused).

## Exit criteria

> Golden tests for one template, an injection corpus (shell metacharacters, YAML and XML tricks) never reaches output

## Tasks

- [x] Closed primitives in `quartier-render`: `file`, `directory`, `unit`, `user`,
      `artifact` (digest-pinned); nothing else can appear in output
- [x] cloud-config built from typed structures and serialized; no string templates, no
      `runcmd` built from customer values
- [x] Choice of YAML serializer (serde_yaml is archived; evaluate a maintained crate, for
      example serde-saphyr) recorded in an ADR (serde-saphyr, ADR-0004; `serde_yaml` banned
      in `deny.toml`)
- [x] Claims (paths, ports, units, users) per primitive, and conflict checks between them
- [ ] Settings-file ingest for one format: parse, check against the template's allow-list,
      re-serialize with the typed serializer (quick-xml for Ignite XML)
- [x] Rendered cloud-config checked with `cloud-init schema` in CI
- [x] Golden snapshots (insta) for one template version
- [x] Injection corpus in `quartier-testkit` (shell metacharacters, YAML and XML tricks,
      cloud-config directives, path traversal, control bytes) run through validator and
      renderer on every change; every entry rejected or inert in its slot
- [x] Property tests (proptest): rendering is deterministic, parse(render(x)) recovers x:
      every valid instance, end to end (`lib.rs`); base64 and the hostname under YAML 1.1's
      implicit types (`cloud_config.rs`); systemd quoting (`unit.rs`); the Spring XML
      (`ignite.rs`). Also that an admitted `clusterName` changes only its own slot and an
      arbitrary string is refused or inert
- [ ] Fuzzing (cargo-fuzz) on the renderer and the settings ingest (the renderer: done,
      `fuzz/fuzz_targets/render.rs`, in CI with `make fuzz`; the ingest comes with it)
- [x] `quartier template render --dry-run` in the CLI over the same code
- [ ] ADRs for the primitive set and the settings format; threat-model pass (ADR-0010 covers
      the primitive set and Spring XML's refusals, with a threat-model pass; the ADR for
      ingesting an uploaded settings file comes with that work)

## Dependencies

Roadmap 01 (validated values are the renderer's only input) and roadmap 00.

## Risks and open questions

- **Renderer injection bug**: a customer value becomes root code on first boot.
  Mitigation: closed vocabulary, injection corpus, fuzzing, validation in admission and
  in the controller.
- Open: which settings-file formats must be supported first (Ignite XML, YAML)?
- cloud-init's own parsing quirks (merge keys, multi-document input, `#cloud-config`
  header handling) are part of the corpus, not assumed away by the serializer.
