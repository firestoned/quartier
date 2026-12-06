<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0015: Settings-file ingest: an upload becomes parameter values

**Status:** Accepted · **Date:** 2026-12-05

## Context

ADR-0003 promises that a settings upload is parsed, allow-listed and re-serialized, so the
customer's bytes never reach the VM. Roadmap 02 left the ingest open, and nothing in the
`AppInstance` can carry an upload today. Customers who already run Apache Ignite have its
Spring XML configuration, and asking them to retype it as `values` is friction. Spring XML
is also a programming language in disguise: a `<bean>` instantiates any class on the
classpath, `#{...}` evaluates SpEL, `${...}` resolves placeholders, `<import>` loads more
files, and a DTD declares entities.

The template's parameters are already the closed vocabulary (ADR-0003, ADR-0013). They are
validated twice, once by the admission policy and once by the controller, and rendered by
the workload's builder (ADR-0010). A second allow-list of XML properties would be a second
vocabulary and a second path into user-data.

## Decision

1. **An upload is another way of writing values.** The ingest parses a settings file into
   values for the template's existing parameters and returns nothing else. Those values
   are validated by the same schema and rendered by the same builder as any other value,
   so the output is the builder's XML, not the customer's. Nothing new reaches user-data.
2. **One pure parser per format, the inverse of the builder.** The ingest lives in
   `quartier-render` (`crates/quartier-render/src/ingest.rs`; pure, no I/O, ADR-0008),
   beside the builder that writes the same format, and maps each property back through
   that builder's own units. Ignite's Spring XML comes first. Another format is another
   ADR.
3. **Ignite's Spring XML: a closed grammar.** The ingest accepts:
   - UTF-8, at most 64 KiB, nested at most 12 elements deep, with an optional XML
     declaration and comments (ignored);
   - a root `<beans>` with only the `xmlns`, `xmlns:xsi` and `xsi:schemaLocation`
     attributes, holding exactly one
     `<bean class="org.apache.ignite.configuration.IgniteConfiguration">`, which may also
     have an `id`.

   Inside that bean, only these properties, each at most once:

   | Property path | Parameter |
   | --- | --- |
   | `userAttributes` → `<map>` → `<entry key="quartier.io/cluster-name" value=…/>` | `clusterName` |
   | `dataStorageConfiguration` (`DataStorageConfiguration`) → `walMode` | `walMode` |
   | … → `defaultDataRegionConfiguration` (`DataRegionConfiguration`) → `persistenceEnabled` | `persistence` |
   | … → `defaultDataRegionConfiguration` → `maxSize`, in bytes, a whole number of MiB | `dataRegionMiB` |
   | `clientConnectorConfiguration` (`ClientConnectorConfiguration`) → `port` | `thinClientPort` |

   A leaf property is `<property name=… value=…/>`, with a decimal integer, `true` or
   `false`, or text. Everything else is refused, never dropped: a property the builder
   sets itself (`igniteInstanceName`, `workDirectory`, `discoverySpi`, …), an unknown
   property, element, attribute or bean class, a duplicate, a doctype (and with it every
   entity declaration), a processing instruction, CDATA, text outside an element, an entity
   other than XML's five predefined ones and character references, and `#{` or `${` in any
   value. Silently dropping a setting would leave the customer believing it applied.
4. **Refusals name the place and the rule, never the value** (ADR-0003). A refusal reads
   like `settings: dataStorageConfiguration/walMode: set twice`. A place is built from
   the grammar's own names. An unknown element or property is named only when its name
   is a plain identifier (`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`), as an unknown parameter key
   is (`crates/quartier-schema/src/rules.rs`), and is shown as `(unprintable name)`
   otherwise.
5. **Two ways in, one parser.**
   - **The CLI.** `quartier instance from-settings` reads a template and a settings file
     and prints an `AppInstance` whose `values` carry the result. The cluster never sees
     the XML, and both admission and the controller check every value.
   - **A ConfigMap.** `spec.settingsFrom.configMapKeyRef` (`name`, `key`) names a
     ConfigMap in the instance's namespace. The ConfigMap must carry the label
     `quartier.io/settings: "true"`. The controller reads and ingests it on every
     reconcile and merges the result with `spec.values`. A parameter set in both places is
     refused, because neither source should silently win. The controller watches labelled
     ConfigMaps only, so an edit to one re-renders the instances that reference it.
     The refusal reasons are `SettingsNotFound` (no ConfigMap, no such key, or the label
     is missing) and `SettingsInvalid` (the ingest refused the file, or the merge
     conflicts). Neither carries any of the file's content.
6. **Values from a ConfigMap are checked once.** The admission policy cannot parse XML, so
   it sees only `spec.values` and the shape of `settingsFrom`. The controller's ingest and
   validation are the gate, they run on every reconcile, and a refusal builds nothing. A
   customer who wants admission to check every value uses the CLI route.
7. **RBAC grows by one read.** The controller gets `get`, `list` and `watch` on ConfigMaps,
   with its watch filtered to the label. It never writes a ConfigMap.
8. **Fuzzed and property-tested like the renderer.** A cargo-fuzz target (`ingest`) feeds
   arbitrary bytes to the ingest. It must never panic, and anything it accepts must be
   values of the right types for the five parameters. A property test proves that writing
   any set of those values as a customer would, then ingesting it, gives the same values
   back. Every refusal class has a unit test, and the hostile XML in the injection corpus
   goes through the ingest too.

## Consequences

- An Ignite customer can bring the settings quartier supports in Ignite's own format. A
  real-world file that sets anything else is refused, and the message names the first
  property it cannot take. Supporting more of Ignite means more parameters (and their
  ADR), not a wider parser.
- The customer's XML is never written to the VM, only the values taken from it. A Spring
  feature that the parser does not model cannot pass through.
- The `AppInstance` API gains one optional field. Instances without it behave exactly as
  before, and their rendered output and digest do not change.
- A ConfigMap edit replaces the instance's VM, as a changed value does (ADR-0005).
- Values from a ConfigMap skip admission (decision 6). A refusal appears in the instance's
  status, not at `kubectl apply`. This is a usability cost, not a security one: the
  controller's check is the authoritative one in both routes.
