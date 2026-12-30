# Changelog

### Breaking Changes

* **license:** `fleet-license-gen` administrative utility has been deprecated and removed. Operators and administrators should install the official centralized multi-product license CLI:
  ```bash
  go install github.com/divmora/license-go/cmd/license-cli@v1.0.0
  ```

## [0.31.3](https://github.com/divmora/gitlab-fleet-governor/compare/v0.31.2...v0.31.3) (2026-12-30)


### Bug Fixes

* **governance:** ignore group labels in the project label check ([#221](https://github.com/divmora/gitlab-fleet-governor/issues/221)) ([c93bd06](https://github.com/divmora/gitlab-fleet-governor/commit/c93bd066eba0e9377b9c47efc0e68be800f4150f)), refs [#220](https://github.com/divmora/gitlab-fleet-governor/issues/220)
* keep running when a project has merge requests off, and report failed targets ([#223](https://github.com/divmora/gitlab-fleet-governor/issues/223)) ([f4ae13f](https://github.com/divmora/gitlab-fleet-governor/commit/f4ae13f4ccbf68bbab602c12efbb3b6495dc439e)), refs [#219](https://github.com/divmora/gitlab-fleet-governor/issues/219)

## [0.31.2](https://github.com/divmora/gitlab-fleet-governor/compare/v0.31.1...v0.31.2) (2026-12-22)


### Bug Fixes

* **docker:** install OS security fixes in both images ([#212](https://github.com/divmora/gitlab-fleet-governor/issues/212)) ([10b7849](https://github.com/divmora/gitlab-fleet-governor/commit/10b784914cb698c8040b6f1038a324f44fedb99f))

## [0.31.1](https://github.com/divmora/gitlab-fleet-governor/compare/v0.31.0...v0.31.1) (2026-12-22)


### Bug Fixes

* **governance:** apply approval rule branches and add default-branch targeting ([#210](https://github.com/divmora/gitlab-fleet-governor/issues/210)) ([439e077](https://github.com/divmora/gitlab-fleet-governor/commit/439e0775736d7ba4bdd85dd4f1ed98350c4073ce)), refs [#209](https://github.com/divmora/gitlab-fleet-governor/issues/209)

## [0.31.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.30.0...v0.31.0) (2026-12-21)


### Features

* **governance:** labels reconciler for standard group labels and managed scopes ([#205](https://github.com/divmora/gitlab-fleet-governor/issues/205)) ([08e86f9](https://github.com/divmora/gitlab-fleet-governor/commit/08e86f9e6c26d9e926107806c007c197975163d8)), refs [#204](https://github.com/divmora/gitlab-fleet-governor/issues/204)

## [0.30.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.29.0...v0.30.0) (2026-12-16)


### Features

* **audit:** access_tokens module for personal, project and group access tokens ([#192](https://github.com/divmora/gitlab-fleet-governor/issues/192)) ([6d2c4d9](https://github.com/divmora/gitlab-fleet-governor/commit/6d2c4d9c975e94c911179493f8f97339cd861375)), refs [#190](https://github.com/divmora/gitlab-fleet-governor/issues/190)
* **audit:** instance_users module lists administrators, external users and users without 2FA ([#193](https://github.com/divmora/gitlab-fleet-governor/issues/193)) ([7660833](https://github.com/divmora/gitlab-fleet-governor/commit/7660833f92dcbe40732e14fdf7bd1b1ceb16b811)), refs [#191](https://github.com/divmora/gitlab-fleet-governor/issues/191)
* **secrets:** HashiCorp Vault KV v2 backend for vault:// references ([#195](https://github.com/divmora/gitlab-fleet-governor/issues/195)) ([1f74c7c](https://github.com/divmora/gitlab-fleet-governor/commit/1f74c7c2fa00f5b4361020fd352a8063d5659052))
* **secrets:** Helm, operator, CloudFormation wiring, docs and Studio UI for secret references ([#194](https://github.com/divmora/gitlab-fleet-governor/issues/194)) ([1ff77c7](https://github.com/divmora/gitlab-fleet-governor/commit/1ff77c7c0b04cb48fc76e111d27d8990011ee17d))
* **secrets:** secret reference resolver + AWS Secrets Manager / SSM backend ([#188](https://github.com/divmora/gitlab-fleet-governor/issues/188)) ([de0472e](https://github.com/divmora/gitlab-fleet-governor/commit/de0472ec723f2ffd43db1927fc65175c00ebfa61))

## [0.29.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.28.0...v0.29.0) (2026-12-13)


### Features

* **audit:** SARIF 2.1.0 output for audit findings ([#181](https://github.com/divmora/gitlab-fleet-governor/issues/181)) ([64fce50](https://github.com/divmora/gitlab-fleet-governor/commit/64fce50ad9bf4951b4476dc2b7228e3be5da8b30)), closes [#179](https://github.com/divmora/gitlab-fleet-governor/issues/179)
* **license:** add audit and trial plans ([#180](https://github.com/divmora/gitlab-fleet-governor/issues/180)) ([98a6345](https://github.com/divmora/gitlab-fleet-governor/commit/98a63459b549c396721f6ce00067c0716cc4a5f3))
* real-time GitLab webhook receiver (serve) ([#183](https://github.com/divmora/gitlab-fleet-governor/issues/183)) ([5fbee4a](https://github.com/divmora/gitlab-fleet-governor/commit/5fbee4a9efbe8c374b2ecd9cc470647bcc9875b0)), closes [#178](https://github.com/divmora/gitlab-fleet-governor/issues/178)

## [0.28.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.27.0...v0.28.0) (2026-12-12)


### Features

* **audit:** make the xlsx report filterable and less noisy ([#176](https://github.com/divmora/gitlab-fleet-governor/issues/176)) ([f73bc98](https://github.com/divmora/gitlab-fleet-governor/commit/f73bc989ffd04efd5feba1890b44d532541f397a))


### Bug Fixes

* **audit:** flag blocked and deactivated members that keep access ([#168](https://github.com/divmora/gitlab-fleet-governor/issues/168)) ([c27473b](https://github.com/divmora/gitlab-fleet-governor/commit/c27473b7460acb2aa6a86f118dc2d42b133a0112)), closes [#161](https://github.com/divmora/gitlab-fleet-governor/issues/161)
* **audit:** match default branch protection by name or wildcard ([#171](https://github.com/divmora/gitlab-fleet-governor/issues/171)) ([e8595df](https://github.com/divmora/gitlab-fleet-governor/commit/e8595df2c1e6786577eea475302d0fae4d26b9d1)), closes [#164](https://github.com/divmora/gitlab-fleet-governor/issues/164)
* **audit:** only flag disabled code owner approval when CODEOWNERS exists ([#172](https://github.com/divmora/gitlab-fleet-governor/issues/172)) ([cd83bb7](https://github.com/divmora/gitlab-fleet-governor/commit/cd83bb7c360f2d43b577bf5995c303b2748bd7b4)), closes [#163](https://github.com/divmora/gitlab-fleet-governor/issues/163)
* **audit:** page through direct project members in user_access ([#173](https://github.com/divmora/gitlab-fleet-governor/issues/173)) ([7bae24a](https://github.com/divmora/gitlab-fleet-governor/commit/7bae24a4c6e0c781417a5d1ca67dab277fbfdd0d)), closes [#165](https://github.com/divmora/gitlab-fleet-governor/issues/165)
* **audit:** point inherited members at the group that grants access ([#170](https://github.com/divmora/gitlab-fleet-governor/issues/170)) ([67c5ac1](https://github.com/divmora/gitlab-fleet-governor/commit/67c5ac18d1938a246bba9c2f986a0efea1f0e5a0)), closes [#162](https://github.com/divmora/gitlab-fleet-governor/issues/162)
* **audit:** report checks that fail instead of dropping their findings ([#174](https://github.com/divmora/gitlab-fleet-governor/issues/174)) ([6cd3969](https://github.com/divmora/gitlab-fleet-governor/commit/6cd3969770b6f211ba8184f4ee121e4db332a170)), closes [#160](https://github.com/divmora/gitlab-fleet-governor/issues/160)
* **audit:** warn when service_accounts emails can't match a non-admin token ([#175](https://github.com/divmora/gitlab-fleet-governor/issues/175)) ([e0507f1](https://github.com/divmora/gitlab-fleet-governor/commit/e0507f1df032384ad15b18e07223ba4f0a1feed1)), closes [#166](https://github.com/divmora/gitlab-fleet-governor/issues/166)

## [0.27.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.26.0...v0.27.0) (2026-12-11)


### Features

* **notify:** report applied changes as a success, not as issues ([#158](https://github.com/divmora/gitlab-fleet-governor/issues/158)) ([0b61d2a](https://github.com/divmora/gitlab-fleet-governor/commit/0b61d2ae35c6b1ebf18191290116771fcf40a2e2))

## [0.26.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.25.0...v0.26.0) (2026-12-11)


### Features

* **notify:** use one message layout for Slack, Teams and Google Chat ([#157](https://github.com/divmora/gitlab-fleet-governor/issues/157)) ([8178c39](https://github.com/divmora/gitlab-fleet-governor/commit/8178c399c1d340181522c4c3a6a1d4d5cefba7db))
* **pages:** add 128px and 256px logo icons to Pages site ([#155](https://github.com/divmora/gitlab-fleet-governor/issues/155)) ([db955f8](https://github.com/divmora/gitlab-fleet-governor/commit/db955f882ff1405bda6558a22d594af20bf69b0e))

## [0.25.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.24.1...v0.25.0) (2026-12-11)


### Features

* **notify:** add Google Chat notifications ([#153](https://github.com/divmora/gitlab-fleet-governor/issues/153)) ([ce5b271](https://github.com/divmora/gitlab-fleet-governor/commit/ce5b2718dd7bba821b2c504e05dc8d3862d2183e))

## [0.24.1](https://github.com/divmora/gitlab-fleet-governor/compare/v0.24.0...v0.24.1) (2026-12-11)


### Bug Fixes

* **operator:** mount the service account token so cluster-bound licenses verify ([#152](https://github.com/divmora/gitlab-fleet-governor/issues/152)) ([ae456ae](https://github.com/divmora/gitlab-fleet-governor/commit/ae456ae9ad1544875871043662b98ece8cd38822)), closes [#151](https://github.com/divmora/gitlab-fleet-governor/issues/151)
* **release:** build GoReleaser binaries with the signed build date ([#149](https://github.com/divmora/gitlab-fleet-governor/issues/149)) ([5ab3ac5](https://github.com/divmora/gitlab-fleet-governor/commit/5ab3ac5f32ec5a49ed170990a5f256a91443819c))

## [0.24.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.23.0...v0.24.0) (2026-12-11)


### Features

* **deploy:** add Helm chart for Kubernetes CronJobs ([#144](https://github.com/divmora/gitlab-fleet-governor/issues/144)) ([b838ddf](https://github.com/divmora/gitlab-fleet-governor/commit/b838ddf0d33610ad3c0a3e1a5a798444a9d22d50))
* **operator:** add GitLabFleetPolicy CRD and controller ([#147](https://github.com/divmora/gitlab-fleet-governor/issues/147)) ([880b041](https://github.com/divmora/gitlab-fleet-governor/commit/880b041c63c453501fa6f07f9233ccaf538e061a))


### Bug Fixes

* **deps:** bump alpine 3.25, Go 1.27.5 and x/net v0.65.0 ([#145](https://github.com/divmora/gitlab-fleet-governor/issues/145)) ([57af4d8](https://github.com/divmora/gitlab-fleet-governor/commit/57af4d8ffbb3e18722d7f206a8e1571173e548cc))
* **release:** bump Helm chart appVersion via generic updater ([#148](https://github.com/divmora/gitlab-fleet-governor/issues/148)) ([0d57255](https://github.com/divmora/gitlab-fleet-governor/commit/0d572550f1efeb88b078983c03ef59f2d19dd5f3))

## [0.23.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.22.0...v0.23.0) (2026-12-08)


### Features

* **audit:** policy_drift module reports drift from every policy section ([#141](https://github.com/divmora/gitlab-fleet-governor/issues/141)) ([c30f2da](https://github.com/divmora/gitlab-fleet-governor/commit/c30f2da551148ff6e700bd802a80507163b9b129))


### Bug Fixes

* **deps:** bump AWS SDK, UI dependencies and TypeScript 7 ([#138](https://github.com/divmora/gitlab-fleet-governor/issues/138)) ([19ec8c4](https://github.com/divmora/gitlab-fleet-governor/commit/19ec8c4c84e4d1842d1829bda4e67d3ea6feaf2a))
* **deps:** bump Go 1.27.4, GitLab client-go v3, pnpm 12 and Node 26 ([#142](https://github.com/divmora/gitlab-fleet-governor/issues/142)) ([370a234](https://github.com/divmora/gitlab-fleet-governor/commit/370a2343ea8735372dce04fb7f1fa1d48e0dd01c))

## [0.22.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.21.0...v0.22.0) (2026-11-24)


### ⚠ BREAKING CHANGES

* **license:** audit features that needed a licence (Excel export, SMTP, multi-instance, audits over 25 projects) now need it with --dry-run too; notifications need Pro in dry-run runs; and a revoked or invalid licence key now fails dry-run runs instead of being ignored.

### Features

* **templates:** compliance starter policies and the init command ([#129](https://github.com/divmora/gitlab-fleet-governor/issues/129)) ([8bb4b24](https://github.com/divmora/gitlab-fleet-governor/commit/8bb4b24f92ebbf894edb420afe7f89edd9360948)), closes [#55](https://github.com/divmora/gitlab-fleet-governor/issues/55)


### Bug Fixes

* **license:** license audits and notifications as production use ([#127](https://github.com/divmora/gitlab-fleet-governor/issues/127)) ([d4fc5c9](https://github.com/divmora/gitlab-fleet-governor/commit/d4fc5c9a724c83b1222c72a893319dc1c01d70dc)), closes [#118](https://github.com/divmora/gitlab-fleet-governor/issues/118)

## [0.21.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.20.0...v0.21.0) (2026-11-24)


### Features

* **audit:** deploy keys, deploy tokens and group settings audit modules ([#123](https://github.com/divmora/gitlab-fleet-governor/issues/123)) ([746cafe](https://github.com/divmora/gitlab-fleet-governor/commit/746cafebbc6987297b68dc7312f81d6f3bbde4da)), closes [#54](https://github.com/divmora/gitlab-fleet-governor/issues/54)
* **notifications:** Slack, Teams, SNS and webhook summaries after run and audit ([#125](https://github.com/divmora/gitlab-fleet-governor/issues/125)) ([34d3a71](https://github.com/divmora/gitlab-fleet-governor/commit/34d3a7122cec6d3bf8ebaf7f4a7e3f2b307c64b1))


### Bug Fixes

* **lambda:** don't read licence file paths from config for notifications ([#126](https://github.com/divmora/gitlab-fleet-governor/issues/126)) ([6589beb](https://github.com/divmora/gitlab-fleet-governor/commit/6589beb0d4f53e6a40a895ff4f901f0580a88672))

## [0.20.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.19.0...v0.20.0) (2026-11-24)


### Features

* **governance:** deploy keys and deploy tokens reconcilers ([#122](https://github.com/divmora/gitlab-fleet-governor/issues/122)) ([e413009](https://github.com/divmora/gitlab-fleet-governor/commit/e413009376aa8a966189aaaa6defc56ea629a31e)), part of [#54](https://github.com/divmora/gitlab-fleet-governor/issues/54)
* **governance:** group_settings reconciler ([#119](https://github.com/divmora/gitlab-fleet-governor/issues/119)) ([9c6067b](https://github.com/divmora/gitlab-fleet-governor/commit/9c6067bb9ebd79bc938db685775b8918745d58df))
* **governance:** project security settings, job token scope and secret push protection ([#121](https://github.com/divmora/gitlab-fleet-governor/issues/121)) ([9d2ea87](https://github.com/divmora/gitlab-fleet-governor/commit/9d2ea87dbc91b5d0860d51fb0adb4a34b1ecb47a))

## [0.19.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.18.0...v0.19.0) (2026-11-24)


### Features

* **platform:** audit, export and merge with multi-instance policies ([#116](https://github.com/divmora/gitlab-fleet-governor/issues/116)) ([8f279a9](https://github.com/divmora/gitlab-fleet-governor/commit/8f279a9ebaff79d50976e3f19c7e7e844434e15e)), closes [#57](https://github.com/divmora/gitlab-fleet-governor/issues/57)
* **platform:** per-instance policy overrides and config render ([#114](https://github.com/divmora/gitlab-fleet-governor/issues/114)) ([5c7c5ec](https://github.com/divmora/gitlab-fleet-governor/commit/5c7c5ececdbb58ee3ab23a2456c5c042bead43c6))


### Bug Fixes

* **security:** escape GitLab data in audit reports ([#117](https://github.com/divmora/gitlab-fleet-governor/issues/117)) ([f180f0f](https://github.com/divmora/gitlab-fleet-governor/commit/f180f0f622d066f33aea851b7d782ca82a75e204))

## [0.18.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.17.1...v0.18.0) (2026-11-24)


### Features

* **platform:** govern several GitLab instances from one policy ([#113](https://github.com/divmora/gitlab-fleet-governor/issues/113)) ([e81b326](https://github.com/divmora/gitlab-fleet-governor/commit/e81b326a708f8a01b6f2664627a46764282b0411)), part of [#57](https://github.com/divmora/gitlab-fleet-governor/issues/57)


### Bug Fixes

* **security:** load Lambda config through an S3-only loader ([#110](https://github.com/divmora/gitlab-fleet-governor/issues/110)) ([de5251a](https://github.com/divmora/gitlab-fleet-governor/commit/de5251aa4d45868f25efbd1dca36dd91b8f6dd3e))
* **security:** sanitise configs supplied by Lambda events ([#112](https://github.com/divmora/gitlab-fleet-governor/issues/112)) ([d6435b3](https://github.com/divmora/gitlab-fleet-governor/commit/d6435b3886f2adf53d84384d496fcd5d444a2517))

## [0.17.1](https://github.com/divmora/gitlab-fleet-governor/compare/v0.17.0...v0.17.1) (2026-11-23)


### Bug Fixes

* **license:** upgrade license-go to v1.4.3 and document network & CRL connectivity ([#98](https://github.com/divmora/gitlab-fleet-governor/issues/98)) ([6c6e454](https://github.com/divmora/gitlab-fleet-governor/commit/6c6e454396478bf8a4af7b7007c748399164d8c1))
* **security:** restrict Lambda config_s3_uri to S3 and fix Policy Studio YAML escaping ([#109](https://github.com/divmora/gitlab-fleet-governor/issues/109)) ([6d28e64](https://github.com/divmora/gitlab-fleet-governor/commit/6d28e6477c7cccfb84adcc140580e713250ab8aa))

## [0.17.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.16.0...v0.17.0) (2026-10-29)


### Features

* add conflict-aware branch merge via merge request reconciler and CLI command ([c66132e](https://github.com/divmora/gitlab-fleet-governor/commit/c66132e0e8fc45e2973ba5e1230b0c3e6d5f8900))


### Bug Fixes

* **security:** harden file path handling and prevent uncontrolled path expressions ([efcd2d6](https://github.com/divmora/gitlab-fleet-governor/commit/efcd2d6d9f1cddbd4c369147d8a89ddb172a4dc6))
* **security:** resolve excelize CVEs, sanitize secret template, and harden IaC manifests ([74d60ba](https://github.com/divmora/gitlab-fleet-governor/commit/74d60ba6996034780377e1c2efbce9825f4f0009))
* **version:** annotate Version in version.go for release-please automation ([fff2e5b](https://github.com/divmora/gitlab-fleet-governor/commit/fff2e5b3a70ae88349ce4ae99d592723e83b4289))

## [0.16.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.15.0...v0.16.0) (2026-10-14)


### Features

* **governance:** add protected tags reconciler and compliance audit module ([#53](https://github.com/divmora/gitlab-fleet-governor/issues/53)) ([febcf7d](https://github.com/divmora/gitlab-fleet-governor/commit/febcf7d34f549c992d14bcde1f697d1224a75abe))

## [0.15.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.14.0...v0.15.0) (2026-10-08)


### Features

* **license:** remove DIVMORA_FINGERPRINT and add license fingerprint subcommand ([c1bb339](https://github.com/divmora/gitlab-fleet-governor/commit/c1bb339385945e8bbd69bcdf56a0170bd3b4c2bd))

## [0.14.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.13.0...v0.14.0) (2026-10-07)


### Features

* **license:** add protected_environments to pro tier ([034bf08](https://github.com/divmora/gitlab-fleet-governor/commit/034bf08b182a94899e40fa40e8959e70b5a9bfeb))

## [0.13.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.12.0...v0.13.0) (2026-10-07)


### Features

* **governance:** protected environments reconciler with pruning, wildcards, and audit ([#52](https://github.com/divmora/gitlab-fleet-governor/issues/52)) ([388042e](https://github.com/divmora/gitlab-fleet-governor/commit/388042e52439997fcf1cbc2dead8aa7aa5ba543c))


### Bug Fixes

* **target-branch-rules:** enforce deterministic evaluation order and prevent catch-all shadowing ([#62](https://github.com/divmora/gitlab-fleet-governor/issues/62)) ([5be93a7](https://github.com/divmora/gitlab-fleet-governor/commit/5be93a72d5a5c3120b24ffd1229171eb41396158))

## [0.12.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.11.0...v0.12.0) (2026-10-07)


### Features

* **governance:** add protected environments reconciler ([#73](https://github.com/divmora/gitlab-fleet-governor/issues/73)) ([bf7a735](https://github.com/divmora/gitlab-fleet-governor/commit/bf7a735dda5bcb93464e79530ac18e8cbe6de11c))

## [0.11.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.10.0...v0.11.0) (2026-09-29)


### Features

* **deploy:** add CloudFormation templates for AWS Lambda and ECS Fargate ([b2df375](https://github.com/divmora/gitlab-fleet-governor/commit/b2df3751c4bf009d209c902d7f9d134accc9bcb3))
* **governance:** repository file & CODEOWNERS sync reconciler ([#63](https://github.com/divmora/gitlab-fleet-governor/issues/63)) ([f4e48a5](https://github.com/divmora/gitlab-fleet-governor/commit/f4e48a5fe48a98ee47384780081af30fbb69f8bf))
* **onboarding:** add `export` command for reverse-sync of live fleet state to policy.yaml ([#60](https://github.com/divmora/gitlab-fleet-governor/issues/60)) ([bb91d06](https://github.com/divmora/gitlab-fleet-governor/commit/bb91d063aae99716dcfa6f815425e96c1fbf763b))

## [0.10.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.9.0...v0.10.0) (2026-09-24)


### Features

* **governance:** support merge request branch workflow (target branch rules) ([#48](https://github.com/divmora/gitlab-fleet-governor/issues/48)) ([28a8805](https://github.com/divmora/gitlab-fleet-governor/commit/28a8805f8a3c42f53cc609d3e45ee4cf383f1965))

## [0.9.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.8.0...v0.9.0) (2026-09-22)


### Features

* **license:** upgrade to license-go v1.3.0 and support offline/remote CRL revocation ([#44](https://github.com/divmora/gitlab-fleet-governor/issues/44)) ([02344dc](https://github.com/divmora/gitlab-fleet-governor/commit/02344dcd830a35879373107f088c227ddca423fb))
* **license:** upgrade to license-go v1.3.1 ([#47](https://github.com/divmora/gitlab-fleet-governor/issues/47)) ([0aa9f50](https://github.com/divmora/gitlab-fleet-governor/commit/0aa9f50f9411d7e154045cfda654a05d969bbb58))

## [0.8.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.7.0...v0.8.0) (2026-09-19)


### ⚠ BREAKING CHANGES

* **license:** cmd/fleet-license-gen has been removed. Operators should install github.com/divmora/license-go/cmd/license-cli@v1.0.0.

### Features

* **discovery:** handle projects marked for deletion in discovery, audit, and engine ([17a214d](https://github.com/divmora/gitlab-fleet-governor/commit/17a214dfdf493c9e3185898b925932da543c762e))
* **license:** adopt pro and enterprise tier-to-features matrix resolution ([020782b](https://github.com/divmora/gitlab-fleet-governor/commit/020782b3ae9812fed352817faadc731978ed3b02))
* **license:** modernize provenance evaluation, adopt standardized status cards, and deprecate fleet-license-gen ([89db5ca](https://github.com/divmora/gitlab-fleet-governor/commit/89db5ca3a5b3337e7c663a7b63456b49d44349fb))
* **license:** unify commercial licensing under DIVMORA_LICENSE_KEY with multi-product claim scoping ([4016010](https://github.com/divmora/gitlab-fleet-governor/commit/40160107b3041c6af04a11b6ab926bf032f115f7))
* **license:** upgrade to license-go v0.5.0 and adopt upstream keyring, scoping, and host primitives ([d2d38a7](https://github.com/divmora/gitlab-fleet-governor/commit/d2d38a769aa48885e46b4c31fc51fd855ba75d7f))
* **license:** upgrade to license-go v0.6.0 and adopt release attestation, declarative BSL grants, and status formatters ([d43c4f8](https://github.com/divmora/gitlab-fleet-governor/commit/d43c4f8e6682811475c9b5a81d58514c017a26b1))
* **license:** upgrade to license-go v0.7.0 and adopt native placeholder attestation ([6b98fa6](https://github.com/divmora/gitlab-fleet-governor/commit/6b98fa611401f99d5ca51125daae3fc2441cfe65))
* **license:** upgrade to license-go v1.0.0 and standardize runtime verification without regressions ([#39](https://github.com/divmora/gitlab-fleet-governor/issues/39)) ([df56f54](https://github.com/divmora/gitlab-fleet-governor/commit/df56f54a65ec80c83ffe20a777ea47db83ddd13c))
* **license:** upgrade to license-go v1.1.0 ([30dd8a3](https://github.com/divmora/gitlab-fleet-governor/commit/30dd8a3a93eb5b1a0b96a345fe634ddd16a7e3ef))


### Bug Fixes

* **docker:** correct entrypoint CMD to ["bootstrap"] and copy only to task root ([#38](https://github.com/divmora/gitlab-fleet-governor/issues/38)) ([e56d732](https://github.com/divmora/gitlab-fleet-governor/commit/e56d732c479c32e481d63c8390682fd9ec3a4922))


### Miscellaneous Chores

* **license:** deprecate and remove legacy cmd/fleet-license-gen ([#40](https://github.com/divmora/gitlab-fleet-governor/issues/40)) ([59cd745](https://github.com/divmora/gitlab-fleet-governor/commit/59cd745313b04233592f1a6fe592c2d2b50234ca))

## [0.7.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.6.1...v0.7.0) (2026-09-11)


### Features

* **ci:** add workflow_dispatch to release-please workflow for manual releases ([76174f3](https://github.com/divmora/gitlab-fleet-governor/commit/76174f37717cf3dfa78707e5308dd01e1fb9b785))

## [0.6.1](https://github.com/divmora/gitlab-fleet-governor/compare/v0.6.0...v0.6.1) (2026-09-11)


### Bug Fixes

* **audit:** preserve commercial license in dry-run mode and include governor version in reports ([eceb650](https://github.com/divmora/gitlab-fleet-governor/commit/eceb6504ce5924be5d72b5b700fa4c698e343c3d))

## [0.6.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.5.0...v0.6.0) (2026-09-11)


### Features

* **license:** implement BSL 1.1 commercial licensing and 4-layer defense architecture ([#33](https://github.com/divmora/gitlab-fleet-governor/issues/33)) ([ab1af8a](https://github.com/divmora/gitlab-fleet-governor/commit/ab1af8ad29561cabea9c68c744c34151f41fac2b))

## [0.5.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.4.0...v0.5.0) (2026-09-11)


### Features

* **audit:** add CC and BCC recipient support to SMTP audit distribution ([a86299a](https://github.com/divmora/gitlab-fleet-governor/commit/a86299afa3dca5cc07b5f556324ba9c1310b8e89))

## [0.4.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.3.0...v0.4.0) (2026-09-09)


### Features

* add configurable greeting to audit SMTP email report ([67893b3](https://github.com/divmora/gitlab-fleet-governor/commit/67893b3777aadc4eca174d5a1446d6a46480d04f))
* **audit:** add pipeline retention and unpruned pipeline audit module ([375892d](https://github.com/divmora/gitlab-fleet-governor/commit/375892d09784e858f3590d80a69be39e5cd57c7b))

## [0.3.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.2.0...v0.3.0) (2026-09-08)


### Features

* **audit:** add fleet-wide compliance & security audit command with multi-sheet excel and smtp dispatch ([ec3dde3](https://github.com/divmora/gitlab-fleet-governor/commit/ec3dde3220dd51cc1d8eaa08a8fc85bf9b8296de))
* **audit:** include authenticated token user identity in executive summary and audit reports ([e92914c](https://github.com/divmora/gitlab-fleet-governor/commit/e92914ce8b0fa6374e9906ad292fdb3077da80df))
* **audit:** make service account and bot identification fully configurable by username, custom email, and pattern ([68b0fa9](https://github.com/divmora/gitlab-fleet-governor/commit/68b0fa99f5d71d839c33c3d411dbe2b2220e9660))
* **audit:** recognize GitLab Enterprise service account emails (service_account_*[@noreply](https://github.com/noreply).*) ([6db69b7](https://github.com/divmora/gitlab-fleet-governor/commit/6db69b72a35f379e9dba3049b84498cba348c59e))
* **audit:** separate bot findings, de-prioritize archived projects, resolve user IDs, and add remediation guidelines ([64b1a65](https://github.com/divmora/gitlab-fleet-governor/commit/64b1a65f05bc8211e21090e7e84082bc1158f1a2))
* **deploy:** add kubernetes cronjob manifests and deployment guide ([4e0d61a](https://github.com/divmora/gitlab-fleet-governor/commit/4e0d61a4a829c40d0a634f0e1b822ec9964a1290))


### Bug Fixes

* **audit:** resolve golangci-lint ineffectual assignment and staticcheck cutset warnings ([5e3117b](https://github.com/divmora/gitlab-fleet-governor/commit/5e3117be6bb67c34e8ae0931a1515f5154716408))

## [0.2.0](https://github.com/divmora/gitlab-fleet-governor/compare/v0.1.0...v0.2.0) (2026-09-05)


### Features

* introduce gitlab fleet governor ([d104d9e](https://github.com/divmora/gitlab-fleet-governor/commit/d104d9e3771a1d755fb052da68e4d42ce6d673f4))
