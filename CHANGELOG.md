## [3.6.2](https://github.com/arquivo/caddy-fair-admission/compare/v3.6.1...v3.6.2) (2026-12-10)

### Bug Fixes

* **dependabot:** set commit-message on the caddy group ([bda7c7a](https://github.com/arquivo/caddy-fair-admission/commit/bda7c7aae1666ded70bb72984efd628d9e7c7906))

## [3.6.1](https://github.com/arquivo/caddy-fair-admission/compare/v3.6.0...v3.6.1) (2026-12-10)

### Bug Fixes

* **deps:** update Caddy to v2.11.9 ([6ed9171](https://github.com/arquivo/caddy-fair-admission/commit/6ed9171f1bef306ecdca0903f8d13230dc572854))

## [3.6.0](https://github.com/arquivo/caddy-fair-admission/compare/v3.5.2...v3.6.0) (2026-11-24)

### Features

* **fairness:** serve clients in priority_network first ([d7c7958](https://github.com/arquivo/caddy-fair-admission/commit/d7c795804cedaa571f2fe39cd90839c4afff5f31)), closes [#18](https://github.com/arquivo/caddy-fair-admission/issues/18), references [arquivo/pwa-technologies#1602](https://github.com/arquivo/pwa-technologies/issues/1602)

## [3.5.2](https://github.com/arquivo/caddy-fair-admission/compare/v3.5.1...v3.5.2) (2026-11-23)

### Bug Fixes

* **adaptive_admission:** support streaming and protocol upgrades behind admission ([#16](https://github.com/arquivo/caddy-fair-admission/issues/16)) ([3bf5e08](https://github.com/arquivo/caddy-fair-admission/commit/3bf5e08535bc56c7f77656fad7c80e135098e62d)), closes [#15](https://github.com/arquivo/caddy-fair-admission/issues/15) [#17](https://github.com/arquivo/caddy-fair-admission/issues/17), references [arquivo/pwa-technologies#1602](https://github.com/arquivo/pwa-technologies/issues/1602)

## [3.5.1](https://github.com/arquivo/caddy-fair-admission/compare/v3.5.0...v3.5.1) (2026-11-23)

### Bug Fixes

* **adaptive_admission:** always release a dispatched request's slot ([#14](https://github.com/arquivo/caddy-fair-admission/issues/14)) ([ad06cf8](https://github.com/arquivo/caddy-fair-admission/commit/ad06cf8d3e9931a48aaa0770e5013e4d7a68200a)), closes [#13](https://github.com/arquivo/caddy-fair-admission/issues/13), references [arquivo/pwa-technologies#1602](https://github.com/arquivo/pwa-technologies/issues/1602)

## [3.5.0](https://github.com/arquivo/caddy-fair-admission/compare/v3.4.0...v3.5.0) (2026-11-23)

### Features

* **adaptive_admission:** add opt-in eviction and ahead-only wait projection ([#12](https://github.com/arquivo/caddy-fair-admission/issues/12)) ([ea62ab5](https://github.com/arquivo/caddy-fair-admission/commit/ea62ab5ff315860c74f596066359d894afeaeb7e)), closes [#11](https://github.com/arquivo/caddy-fair-admission/issues/11), references [arquivo/pwa-technologies#1602](https://github.com/arquivo/pwa-technologies/issues/1602)

## [3.4.0](https://github.com/arquivo/caddy-fair-admission/compare/v3.3.0...v3.4.0) (2026-11-13)

### Features

* **fairness:** reload GeoIP databases when the files change ([7663218](https://github.com/arquivo/caddy-fair-admission/commit/76632184d9440154b2dd95653bea023511a9b49e)), closes [arquivo/pwa-technologies#1602](https://github.com/arquivo/pwa-technologies/issues/1602)

## [3.3.0](https://github.com/arquivo/caddy-fair-admission/compare/v3.2.0...v3.3.0) (2026-11-13)

### Features

* **adaptive_admission:** add opt-in queue aging and configurable reject status ([a7e10c8](https://github.com/arquivo/caddy-fair-admission/commit/a7e10c8e68f014f89aaf6fce47ead543dbf8f1df))

### Bug Fixes

* **adaptive_admission:** reject queued requests on timeout or client disconnect ([eba1cd6](https://github.com/arquivo/caddy-fair-admission/commit/eba1cd6743a9bc3510a7e116ec8b8f10d148d539))

## [3.2.0](https://github.com/arquivo/caddy-fair-admission/compare/v3.1.0...v3.2.0) (2026-11-13)

### Features

* **fairness:** add archived_domain scoring dimension ([54f8d12](https://github.com/arquivo/caddy-fair-admission/commit/54f8d12ec0af5b7047db1b2e1bc09efca345dc6d))

## [3.1.0](https://github.com/arquivo/caddy-fair-admission/compare/v3.0.0...v3.1.0) (2026-10-13)

### Features

* **fairness:** add signed session cookie for human-session priority ([089eca0](https://github.com/arquivo/caddy-fair-admission/commit/089eca07d901d326f9dd723d327e2721f2ab3d5d)), closes [arquivo/pwa-technologies#1664](https://github.com/arquivo/pwa-technologies/issues/1664)

## [3.0.0](https://github.com/arquivo/caddy-fair-admission/compare/v2.1.0...v3.0.0) (2026-08-07)


### ⚠ BREAKING CHANGES

* **fairness:** the top-level `exempt_country` Caddyfile directive is removed. Move it onto the relevant `penalty <dimension>` line(s) as exempt_country=<cc>[,<cc>...].

### Code Refactoring

* **fairness:** make exempt_country a per-penalty-dimension arg ([a479629](https://github.com/arquivo/caddy-fair-admission/commit/a4796295497962b4c3f9a0c8b055f9fc86d32bb5))

## [2.1.0](https://github.com/arquivo/caddy-fair-admission/compare/v2.0.0...v2.1.0) (2026-08-07)


### Features

* **fairness:** add presence-based priority divisor to scoring block ([94d4ab8](https://github.com/arquivo/caddy-fair-admission/commit/94d4ab8284214f6f56be29bee3ede43d5a254196))

## [2.0.0](https://github.com/arquivo/caddy-fair-admission/compare/v1.1.0...v2.0.0) (2026-08-07)


### ⚠ BREAKING CHANGES

* **fairness:** the `net24`/`net6` scoring dimension names are renamed to `ipv4_subnet`/`ipv6_subnet` across the Caddyfile `penalty` directive, the JSON config surface, and admin API output. Existing Caddyfiles using `penalty net24`/`penalty net6` must be updated to `penalty ipv4_subnet`/`penalty ipv6_subnet`; no backward-compatible alias is provided.

### Code Refactoring

* **fairness:** rename net24/net6 scoring dimensions to ipv4_subnet/ipv6_subnet ([f971840](https://github.com/arquivo/caddy-fair-admission/commit/f97184054e522933f4ec8728bd26cfbf084895bd))

## [1.1.0](https://github.com/arquivo/caddy-fair-admission/compare/v1.0.0...v1.1.0) (2026-08-07)


### Features

* **fairness:** make scoring dimensions opt-in via `penalty <dim>` ([9f520d5](https://github.com/arquivo/caddy-fair-admission/commit/9f520d50ffb8cf2ce3fb51311bc5068c127dd385))

## 1.0.0 (2026-08-06)


### Features

* add Dockerfile to build caddy with this module via xcaddy ([3a1a12d](https://github.com/arquivo/caddy-fair-admission/commit/3a1a12d0e42bb0c9e10602fd7c2a1baa60317595))
* **adaptive-admission:** wire fairness -> adaptive_admission -> reverse_proxy end-to-end ([f9930fe](https://github.com/arquivo/caddy-fair-admission/commit/f9930fe8c4fbdf6ae954ae70740bf7dd96ba34ea))
* **adaptive_admission:** add bounded priority queue/scheduler ([49c1110](https://github.com/arquivo/caddy-fair-admission/commit/49c111070a8fc76bb963d0f93a1d93262d5074a7))
* **adaptive_admission:** add fixed/adaptive capacity controller ([aff3441](https://github.com/arquivo/caddy-fair-admission/commit/aff3441c49773226dde6a540a9ffc2fc21c1f27d))
* **admin:** add per-backend introspection API for both modules ([14749ae](https://github.com/arquivo/caddy-fair-admission/commit/14749ae64694019d8c4761fdd6f8b8e8bb2e32bc))
* **fairness:** add EWMA-based scoring and penalty computation ([9843244](https://github.com/arquivo/caddy-fair-admission/commit/9843244f4826d7ff4ff337d6b0b1930f8ecd4a08))
* **fairness:** add ingress consumption and request classification ([96ca2c9](https://github.com/arquivo/caddy-fair-admission/commit/96ca2c95b7afc1c70686bdac4bf58773245a45c5))
* **loadtest:** add concurrency ramp/sweep tool and full-chain validation ([e4e9de0](https://github.com/arquivo/caddy-fair-admission/commit/e4e9de0e9e459e9e8e59de87511d57df05057c1e))
* **metrics:** register 14-metric surface and structured admission logging ([314cbb6](https://github.com/arquivo/caddy-fair-admission/commit/314cbb64da885e1c8a01e3734f19040223bf310a))
* **scaffold:** register no-op fairness and adaptive_admission modules ([b7927bf](https://github.com/arquivo/caddy-fair-admission/commit/b7927bf320fa2c974a6df72ad726ca1b91a6b7cb))
