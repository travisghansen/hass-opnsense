# Changelog

## [1.5.0](https://github.com/travisghansen/hass-opnsense/compare/v1.4.3...v1.5.0) (2026-12-28)


### Features

* **config_flow:** show Granular Sync categories in the same form ([#863](https://github.com/travisghansen/hass-opnsense/issues/863)) ([0be6987](https://github.com/travisghansen/hass-opnsense/commit/0be6987920a90e25be2cdfb2bb787b17151a49de))


### Bug Fixes

* **config_flow:** show text for every options flow error ([#866](https://github.com/travisghansen/hass-opnsense/issues/866)) ([a53831a](https://github.com/travisghansen/hass-opnsense/commit/a53831a958e9756aa1a88a1d48e6874172dc36ce))


### Dependencies

* **aiopnsense:** bump to 1.7.0 ([#865](https://github.com/travisghansen/hass-opnsense/issues/865)) ([8809347](https://github.com/travisghansen/hass-opnsense/commit/88093476d09533fee49fb6ef1418cba1210eee30))

## [1.4.3](https://github.com/travisghansen/hass-opnsense/compare/v1.4.2...v1.4.3) (2026-12-26)


### Bug Fixes

* **deps:** drop unpatched orjson from the dev lock ([#857](https://github.com/travisghansen/hass-opnsense/issues/857)) ([781d184](https://github.com/travisghansen/hass-opnsense/commit/781d1846245a46318d45ebeac1c9fcd9a7ac5d04))
* **switch:** fall back to interface when NAT %interface is blank ([#855](https://github.com/travisghansen/hass-opnsense/issues/855)) ([60e0e78](https://github.com/travisghansen/hass-opnsense/commit/60e0e78c1bb0006613fe5385a1152ad611d47bcb))


### Dependencies

* **aiopnsense:** bump to 1.6.4 ([#858](https://github.com/travisghansen/hass-opnsense/issues/858)) ([ad88dec](https://github.com/travisghansen/hass-opnsense/commit/ad88dec4a47afd9077b91743b6a7da704c155b27))
* update prek hooks ([#844](https://github.com/travisghansen/hass-opnsense/issues/844)) ([9f6923a](https://github.com/travisghansen/hass-opnsense/commit/9f6923a290e50d20e410beef6864a6c5cfe8912b))
* update prek hooks ([#859](https://github.com/travisghansen/hass-opnsense/issues/859)) ([a9ceb78](https://github.com/travisghansen/hass-opnsense/commit/a9ceb788f3c31b2cc7e526e4880ee5bacdbc83d5))


### Documentation

* add Marketplace install steps to README ([#862](https://github.com/travisghansen/hass-opnsense/issues/862)) ([78471cd](https://github.com/travisghansen/hass-opnsense/commit/78471cdf6a0653cb8ddf09b7c615f521bfeb7668))


### Build System

* **deps-dev:** bump the python-dependencies group across 1 directory with 6 updates ([#849](https://github.com/travisghansen/hass-opnsense/issues/849)) ([396c091](https://github.com/travisghansen/hass-opnsense/commit/396c0919b212b89f25fe1328b1c1fe213885eb40))
* **deps-dev:** bump the python-dependencies group with 5 updates ([#852](https://github.com/travisghansen/hass-opnsense/issues/852)) ([4b2a060](https://github.com/travisghansen/hass-opnsense/commit/4b2a0608c5e751872cb42a627b76304d38a8c661))
* **deps-dev:** bump the python-dependencies group with 6 updates ([#860](https://github.com/travisghansen/hass-opnsense/issues/860)) ([bf22745](https://github.com/travisghansen/hass-opnsense/commit/bf22745122efd037a9450ef4029e6d17ad7f0671))
* **deps-dev:** bump the python-dependencies group with 7 updates ([#845](https://github.com/travisghansen/hass-opnsense/issues/845)) ([8243cee](https://github.com/travisghansen/hass-opnsense/commit/8243ceef3eb3ca596e85b2238300e444ddcbc3f0))
* **deps:** bump astral-sh/setup-uv ([#848](https://github.com/travisghansen/hass-opnsense/issues/848)) ([f272352](https://github.com/travisghansen/hass-opnsense/commit/f272352c7fea516d16a7b44aff7dca7de7b59428))


### Continuous Integration

* clear the merge conflict label soon after a fix ([#856](https://github.com/travisghansen/hass-opnsense/issues/856)) ([6d42862](https://github.com/travisghansen/hass-opnsense/commit/6d428620b25ebe946e41ad2dc27e4a6d1c35f0f7))
* stop using pull_request_target ([#850](https://github.com/travisghansen/hass-opnsense/issues/850)) ([0f4cd4c](https://github.com/travisghansen/hass-opnsense/commit/0f4cd4c619f227616a5d4d3a7137c257fd023c19))

## [1.4.2](https://github.com/travisghansen/hass-opnsense/compare/v1.4.1...v1.4.2) (2026-12-03)


### Bug Fixes

* link OPNsense patch release notes to the base changelog ([#840](https://github.com/travisghansen/hass-opnsense/issues/840)) ([90cf3ad](https://github.com/travisghansen/hass-opnsense/commit/90cf3adc3ef2b29eb5099e2af92768c9fb7828c8))


### Dependencies

* **aiopnsense:** bump to 1.6.3 ([#843](https://github.com/travisghansen/hass-opnsense/issues/843)) ([6681a1f](https://github.com/travisghansen/hass-opnsense/commit/6681a1fba8a4329e5e3abddbd9615bf145ddff86))


### Code Refactoring

* use aiopnsense for OPNsense version logic ([#841](https://github.com/travisghansen/hass-opnsense/issues/841)) ([c0bd896](https://github.com/travisghansen/hass-opnsense/commit/c0bd89628ccb96a78f350260ed1a94943666214d))

## [1.4.1](https://github.com/travisghansen/hass-opnsense/compare/v1.4.0...v1.4.1) (2026-12-01)


### Dependencies

* **aiopnsense:** bump to 1.6.2 ([#838](https://github.com/travisghansen/hass-opnsense/issues/838)) ([51b2f90](https://github.com/travisghansen/hass-opnsense/commit/51b2f90d36d7966036e9fab825fff02031f784d2))

## [1.4.0](https://github.com/travisghansen/hass-opnsense/compare/v1.3.3...v1.4.0) (2026-11-28)


### Features

* add Unbound DNS Query Stats sensors and get_dns_queries action ([#826](https://github.com/travisghansen/hass-opnsense/issues/826)) ([f48fce0](https://github.com/travisghansen/hass-opnsense/commit/f48fce06aa24dc62bb6ad8979afe2bd3739bfbbf))
* keep DHCP lease sensors under Status Access ([#824](https://github.com/travisghansen/hass-opnsense/issues/824)) ([6503ed5](https://github.com/travisghansen/hass-opnsense/commit/6503ed5d88102156ea26bb72f2c8f1aa023fb075))
* read firmware requirements from aiopnsense ([#814](https://github.com/travisghansen/hass-opnsense/issues/814)) ([7aeba03](https://github.com/travisghansen/hass-opnsense/commit/7aeba03e80c04f66a6eb99f1dfc580b23789b609))
* support VPN Status Access ([#829](https://github.com/travisghansen/hass-opnsense/issues/829)) ([611f00d](https://github.com/travisghansen/hass-opnsense/commit/611f00d688f4c614cd1f04f6b50e7071836f46dc))


### Bug Fixes

* avoid deprecated DeviceInfo setters ([#821](https://github.com/travisghansen/hass-opnsense/issues/821)) ([7b2e2e7](https://github.com/travisghansen/hass-opnsense/commit/7b2e2e7bb18ac348bdf64b75876965675a562b47))
* disable Unbound DNS Query Stats sensors by default ([#837](https://github.com/travisghansen/hass-opnsense/issues/837)) ([71fcbf0](https://github.com/travisghansen/hass-opnsense/commit/71fcbf04ed608ff537cabd90f435dd1d99f279b6))
* Preserve Speedtest sensors during Replacement repair ([#823](https://github.com/travisghansen/hass-opnsense/issues/823)) ([91ffe45](https://github.com/travisghansen/hass-opnsense/commit/91ffe45e35b51b69e1483e9077d2f7f4b734ef0f))
* preserve switches when firewall or service inventory is unknown ([#830](https://github.com/travisghansen/hass-opnsense/issues/830)) ([98fa7e3](https://github.com/travisghansen/hass-opnsense/commit/98fa7e3d0193bc1f153b3f31a9917f3260b1846a))
* send explicit target state from VPN switches ([#813](https://github.com/travisghansen/hass-opnsense/issues/813)) ([e822a3b](https://github.com/travisghansen/hass-opnsense/commit/e822a3bb823e52a154eb879c172aaf5bc74a79e3))


### Dependencies

* **aiopnsense:** bump to 1.5.0 ([#812](https://github.com/travisghansen/hass-opnsense/issues/812)) ([66f1bb0](https://github.com/travisghansen/hass-opnsense/commit/66f1bb098880a4435b0b1042f836338569a85c1d))
* **aiopnsense:** bump to 1.6.0 ([#822](https://github.com/travisghansen/hass-opnsense/issues/822)) ([2a7d702](https://github.com/travisghansen/hass-opnsense/commit/2a7d7020c6d7223df1d66eafd99b3bac049af668))
* **aiopnsense:** bump to 1.6.1 ([#828](https://github.com/travisghansen/hass-opnsense/issues/828)) ([17ad348](https://github.com/travisghansen/hass-opnsense/commit/17ad34838424dc42486980605c62df4578da77a7))
* update prek hooks ([#805](https://github.com/travisghansen/hass-opnsense/issues/805)) ([09cdcf7](https://github.com/travisghansen/hass-opnsense/commit/09cdcf7c3f56798e1e42be6da113bbb1288ebd5e))
* update prek hooks ([#820](https://github.com/travisghansen/hass-opnsense/issues/820)) ([41255a4](https://github.com/travisghansen/hass-opnsense/commit/41255a4f50fd2cfd6670a705fd94b1ceb010520d))


### Documentation

* add coding standards, domain glossary, and agent skill configuration ([#816](https://github.com/travisghansen/hass-opnsense/issues/816)) ([06b6dd0](https://github.com/travisghansen/hass-opnsense/commit/06b6dd08fa79d9b086bc41df37f3b0382737b79e))
* **agents:** allow read-only network lookups without asking ([#819](https://github.com/travisghansen/hass-opnsense/issues/819)) ([aa58b87](https://github.com/travisghansen/hass-opnsense/commit/aa58b877b241fe897a3677677670d6de998515d3))
* align glossary terms with aiopnsense ([#818](https://github.com/travisghansen/hass-opnsense/issues/818)) ([8736920](https://github.com/travisghansen/hass-opnsense/commit/87369203bb5d1bd3072bf1daeb68cc2a51109d92))


### Miscellaneous Chores

* align user-facing text with the glossary ([#817](https://github.com/travisghansen/hass-opnsense/issues/817)) ([0d98e4d](https://github.com/travisghansen/hass-opnsense/commit/0d98e4d9d7f00ec602dc2fea1b204ae00c063c4b))


### Code Refactoring

* centralize the Python version range ([#834](https://github.com/travisghansen/hass-opnsense/issues/834)) ([db43f53](https://github.com/travisghansen/hass-opnsense/commit/db43f533966ede49cd80d7b0ff8f33172e545a8b))
* type-check voluptuous as probatio and test minimum HA in CI ([#827](https://github.com/travisghansen/hass-opnsense/issues/827)) ([1540387](https://github.com/travisghansen/hass-opnsense/commit/15403876b7f2b8fcf0a88c8932fc2b2ec03e92fa))


### Tests

* cover empty WireGuard inventory in repair reconciliation ([#815](https://github.com/travisghansen/hass-opnsense/issues/815)) ([e33833e](https://github.com/travisghansen/hass-opnsense/commit/e33833e64c5746202db3077a7c900a34e3f4f5ee))
* guard against upstream firmware requests ([#810](https://github.com/travisghansen/hass-opnsense/issues/810)) ([5560de9](https://github.com/travisghansen/hass-opnsense/commit/5560de975db66d07c625ad3491b8e9f8b81b6c2f))
* support Home Assistant 2026.12 DeviceInfo and repair flows ([#836](https://github.com/travisghansen/hass-opnsense/issues/836)) ([ab02acf](https://github.com/travisghansen/hass-opnsense/commit/ab02acf217d787e36b5bbe02b289a3f833169045))


### Build System

* **deps-dev:** bump the python-dependencies group across 1 directory with 8 updates ([#835](https://github.com/travisghansen/hass-opnsense/issues/835)) ([5e0a1e5](https://github.com/travisghansen/hass-opnsense/commit/5e0a1e597fe29afce49e7db13a1c151ed5f2ac01))
* **deps-dev:** bump the python-dependencies group with 6 updates ([#804](https://github.com/travisghansen/hass-opnsense/issues/804)) ([de020c9](https://github.com/travisghansen/hass-opnsense/commit/de020c9f55a6b25457741517b048c03a6a3f4c61))
* **deps-dev:** bump the python-dependencies group with 6 updates ([#807](https://github.com/travisghansen/hass-opnsense/issues/807)) ([089512c](https://github.com/travisghansen/hass-opnsense/commit/089512cfe594725546d71059deb58866383c9af4))
* **deps:** bump py-cov-action/python-coverage-comment-action ([#806](https://github.com/travisghansen/hass-opnsense/issues/806)) ([5373b5c](https://github.com/travisghansen/hass-opnsense/commit/5373b5ca0d380904223a3b4204895655c1909884))
* **deps:** bump the github-actions group with 2 updates ([#832](https://github.com/travisghansen/hass-opnsense/issues/832)) ([7882fd1](https://github.com/travisghansen/hass-opnsense/commit/7882fd1084c1a59dfb7085d6f316fe57939b7d8b))


### Continuous Integration

* verify Home Assistant test environments in both pytest jobs ([#831](https://github.com/travisghansen/hass-opnsense/issues/831)) ([3a37a46](https://github.com/travisghansen/hass-opnsense/commit/3a37a46c61135e50fc61c2289e17e4960ae7b8c1))

## [1.3.3](https://github.com/travisghansen/hass-opnsense/compare/v1.3.2...v1.3.3) (2026-11-07)


### Dependencies

* **aiopnsense:** bump to 1.4.1 ([#802](https://github.com/travisghansen/hass-opnsense/issues/802)) ([c5c4333](https://github.com/travisghansen/hass-opnsense/commit/c5c433369dd877566788aea13315bd5586b45526))
* update prek hooks ([#797](https://github.com/travisghansen/hass-opnsense/issues/797)) ([ad9f7ee](https://github.com/travisghansen/hass-opnsense/commit/ad9f7eed66bd85ef6fa8eccf8b36fed815e90355))


### Tests

* migrate to pytest-homeassistant ([#798](https://github.com/travisghansen/hass-opnsense/issues/798)) ([de8c364](https://github.com/travisghansen/hass-opnsense/commit/de8c364ec6a170dba5220b8afb7e57d5955c2ac1))


### Build System

* **deps-dev:** bump the python-dependencies group with 7 updates ([#801](https://github.com/travisghansen/hass-opnsense/issues/801)) ([fd6b6aa](https://github.com/travisghansen/hass-opnsense/commit/fd6b6aacd7134d03c176546890140a9ad693634c))
* **deps:** bump astral-sh/setup-uv ([#800](https://github.com/travisghansen/hass-opnsense/issues/800)) ([50929a3](https://github.com/travisghansen/hass-opnsense/commit/50929a30329795b3ac80972b3c563c66120be81c))

## [1.3.2](https://github.com/travisghansen/hass-opnsense/compare/v1.3.1...v1.3.2) (2026-11-02)


### Dependencies

* **aiopnsense:** bump to 1.4.0 ([#794](https://github.com/travisghansen/hass-opnsense/issues/794)) ([19f4dfe](https://github.com/travisghansen/hass-opnsense/commit/19f4dfea7a8a0b4d38b9b1263c44778483d71ed4))


### Code Refactoring

* centralize device tracker evidence from normalized neighbor tables ([#796](https://github.com/travisghansen/hass-opnsense/issues/796)) ([e8120c9](https://github.com/travisghansen/hass-opnsense/commit/e8120c913fbfbe20d081dbeee69df3696bc1aef4))

## [1.3.1](https://github.com/travisghansen/hass-opnsense/compare/v1.3.0...v1.3.1) (2026-10-30)


### Bug Fixes

* **deps:** update vulnerable Pillow, certifi, and uv versions ([#785](https://github.com/travisghansen/hass-opnsense/issues/785)) ([665bd1b](https://github.com/travisghansen/hass-opnsense/commit/665bd1b6b2142762a3314a9302787c714ebe23b2))
* prepare device registration for Home Assistant 2026.11 ([#787](https://github.com/travisghansen/hass-opnsense/issues/787)) ([9aa2a06](https://github.com/travisghansen/hass-opnsense/commit/9aa2a0651eba84b4f1b452ea4909b10d9bb151e5))
* retry aiopnsense lock generation during PyPI propagation ([#789](https://github.com/travisghansen/hass-opnsense/issues/789)) ([ca022c2](https://github.com/travisghansen/hass-opnsense/commit/ca022c2414ca607107a1a2ade55fe33ab9273db3))
* verify firmware installation and hotfix availability ([#793](https://github.com/travisghansen/hass-opnsense/issues/793)) ([4e9d629](https://github.com/travisghansen/hass-opnsense/commit/4e9d629be56a4ff2b8bcb2562ca75669bc18a633))


### Dependencies

* **aiopnsense:** bump to 1.3.3 ([#790](https://github.com/travisghansen/hass-opnsense/issues/790)) ([b9e3165](https://github.com/travisghansen/hass-opnsense/commit/b9e31655a80fccb5001ecfe72f706decc98b9b1c))
* update prek hooks ([#781](https://github.com/travisghansen/hass-opnsense/issues/781)) ([c58408b](https://github.com/travisghansen/hass-opnsense/commit/c58408b050dccc7a862312f131f5c797964ee03a))
* update prek hooks ([#788](https://github.com/travisghansen/hass-opnsense/issues/788)) ([a8b7e8a](https://github.com/travisghansen/hass-opnsense/commit/a8b7e8a3d00f3f30611df25febcd45b45167c56e))


### Build System

* **deps-dev:** bump the python-dependencies group with 4 updates ([#783](https://github.com/travisghansen/hass-opnsense/issues/783)) ([1640f01](https://github.com/travisghansen/hass-opnsense/commit/1640f01d79b30da37273e41d31b45cda1814b6af))
* **deps-dev:** bump the python-dependencies group with 5 updates ([#792](https://github.com/travisghansen/hass-opnsense/issues/792)) ([3cf3b56](https://github.com/travisghansen/hass-opnsense/commit/3cf3b565fafec8f731939a1fa2752027d5f1c33d))
* **deps:** bump astral-sh/setup-uv ([#791](https://github.com/travisghansen/hass-opnsense/issues/791)) ([666898a](https://github.com/travisghansen/hass-opnsense/commit/666898abbccced8b16689838c6428d105a6a4396))

## [1.3.0](https://github.com/travisghansen/hass-opnsense/compare/v1.2.1...v1.3.0) (2026-10-19)


### Features

* add IPsec child (phase 2) sensors ([#776](https://github.com/travisghansen/hass-opnsense/issues/776)) ([31afbb6](https://github.com/travisghansen/hass-opnsense/commit/31afbb6c818771d813f22ad2e0dc6a4a0fc0348b))
* add IPsec connection sensors from aiopnsense get_ipsec ([#769](https://github.com/travisghansen/hass-opnsense/issues/769)) ([1c3a445](https://github.com/travisghansen/hass-opnsense/commit/1c3a445d4c917ff3964989f0a9a55d066998815b))
* add IPsec connection switches ([#775](https://github.com/travisghansen/hass-opnsense/issues/775)) ([1554d5e](https://github.com/travisghansen/hass-opnsense/commit/1554d5e70461628f2e21f876f2e39a414346e52e))


### Bug Fixes

* age IPv6 presence using timestamped host observations ([#774](https://github.com/travisghansen/hass-opnsense/issues/774)) ([920514f](https://github.com/travisghansen/hass-opnsense/commit/920514f9030fc3f8ad2abd5aca72e18138d7e3b1))
* refresh aiopnsense metadata when updating lockfile ([#779](https://github.com/travisghansen/hass-opnsense/issues/779)) ([85ecf68](https://github.com/travisghansen/hass-opnsense/commit/85ecf6846c25fac46227988d5585c4325cf846e2))


### Dependencies

* **aiopnsense:** bump to 1.3.0 ([#771](https://github.com/travisghansen/hass-opnsense/issues/771)) ([16b9295](https://github.com/travisghansen/hass-opnsense/commit/16b9295f0f77f611eb899a39d2a342558ce53aef))
* **aiopnsense:** bump to 1.3.1 ([#778](https://github.com/travisghansen/hass-opnsense/issues/778)) ([7a7e8bb](https://github.com/travisghansen/hass-opnsense/commit/7a7e8bb64872e4fa21077249a4f807762f78bf44))
* **aiopnsense:** bump to 1.3.2 ([#780](https://github.com/travisghansen/hass-opnsense/issues/780)) ([269813d](https://github.com/travisghansen/hass-opnsense/commit/269813d549ba81ecf9a5be5668eef355bf0956f7))
* update prek hooks ([#767](https://github.com/travisghansen/hass-opnsense/issues/767)) ([72a926f](https://github.com/travisghansen/hass-opnsense/commit/72a926f13f588bea81289aa214fc7ac863d9bad9))


### Miscellaneous Chores

* assign Snuffy2 as code owner for all files ([#777](https://github.com/travisghansen/hass-opnsense/issues/777)) ([dd621b7](https://github.com/travisghansen/hass-opnsense/commit/dd621b75aef61a9ed2f2b0a79660d4c2937491b4))


### Build System

* **deps-dev:** bump the python-dependencies group with 4 updates ([#773](https://github.com/travisghansen/hass-opnsense/issues/773)) ([7ba58e7](https://github.com/travisghansen/hass-opnsense/commit/7ba58e79fe0f0ae19fbf2392bd23cdf6b2bd9ad0))
* **deps:** bump the github-actions group with 2 updates ([#772](https://github.com/travisghansen/hass-opnsense/issues/772)) ([f231ac5](https://github.com/travisghansen/hass-opnsense/commit/f231ac58e73b9d9c40b1bc3f659ff3beaa5e2d5d))

## [1.2.1](https://github.com/travisghansen/hass-opnsense/compare/v1.2.0...v1.2.1) (2026-10-12)


### Bug Fixes

* retry setup after incomplete OPNsense startup ([#764](https://github.com/travisghansen/hass-opnsense/issues/764)) ([4f97394](https://github.com/travisghansen/hass-opnsense/commit/4f973940f9430b9ff463f50e0dcb925f9f7cf82d))


### Dependencies

* **aiopnsense:** bump to 1.2.1 ([#765](https://github.com/travisghansen/hass-opnsense/issues/765)) ([4203c9a](https://github.com/travisghansen/hass-opnsense/commit/4203c9acaf2115313a1020534393dbd95fc037c5))

## [1.2.0](https://github.com/travisghansen/hass-opnsense/compare/v1.1.0...v1.2.0) (2026-10-11)


### Features

* add interface toggle action ([#756](https://github.com/travisghansen/hass-opnsense/issues/756)) ([6981585](https://github.com/travisghansen/hass-opnsense/commit/69815852f88324b4c74b74a320be1e09b899b650))
* track IPv6 neighbors alongside ARP devices ([#759](https://github.com/travisghansen/hass-opnsense/issues/759)) ([c81a9f4](https://github.com/travisghansen/hass-opnsense/commit/c81a9f44aeb63643b07a0faf3bbe70c2baafde06))


### Bug Fixes

* **ci:** simplify pytest authorization and automated PR coverage ([#760](https://github.com/travisghansen/hass-opnsense/issues/760)) ([9657181](https://github.com/travisghansen/hass-opnsense/commit/9657181d1e903a5c4dc4bad072a9ca49ee2b7fd5))
* **deps:** remediate Dependabot security alerts ([#761](https://github.com/travisghansen/hass-opnsense/issues/761)) ([f72f749](https://github.com/travisghansen/hass-opnsense/commit/f72f7491c5391d3badd6fe114383303278b1deb5))
* gate Dependabot merges on validation checks ([#750](https://github.com/travisghansen/hass-opnsense/issues/750)) ([98773bb](https://github.com/travisghansen/hass-opnsense/commit/98773bbdf273248d2132d5a88190a73fd3f34eb9))
* handle HA schema alias in mypy and pin mypy hook to Python 3.14 ([#757](https://github.com/travisghansen/hass-opnsense/issues/757)) ([d0a5835](https://github.com/travisghansen/hass-opnsense/commit/d0a5835a8f6a6a667e4306639a26fdcd98a42e7c))
* remove redundant awesomeversion manifest requirement ([#745](https://github.com/travisghansen/hass-opnsense/issues/745)) ([4f28836](https://github.com/travisghansen/hass-opnsense/commit/4f28836dd8a134fa112577da0a7ea9c472b931a8))
* **tests:** avoid deprecated DeviceEntry.config_entries in device tracker test ([#758](https://github.com/travisghansen/hass-opnsense/issues/758)) ([3166420](https://github.com/travisghansen/hass-opnsense/commit/31664204888810b0194e324c2738e546ae99b483))
* Update contributing aiopnsense logs ([#740](https://github.com/travisghansen/hass-opnsense/issues/740)) ([1fc1970](https://github.com/travisghansen/hass-opnsense/commit/1fc19708c858e117d5c986dbbce16e309ea51e0a))


### Dependencies

* **aiopnsense:** bump to 1.2.0 ([#755](https://github.com/travisghansen/hass-opnsense/issues/755)) ([3d61008](https://github.com/travisghansen/hass-opnsense/commit/3d61008e87225437b7cca0acaad068afcf699963))
* update prek hooks ([#751](https://github.com/travisghansen/hass-opnsense/issues/751)) ([eaf685f](https://github.com/travisghansen/hass-opnsense/commit/eaf685f742ee2b4d8910299cdd57dee4e9c9134c))


### Miscellaneous Chores

* refresh pydoclint and dependency automation ([#752](https://github.com/travisghansen/hass-opnsense/issues/752)) ([e370d53](https://github.com/travisghansen/hass-opnsense/commit/e370d532e95be59dfc96a12bcb5da2ff40d68629))
* update prek hooks ([#736](https://github.com/travisghansen/hass-opnsense/issues/736)) ([ad46756](https://github.com/travisghansen/hass-opnsense/commit/ad467568df3d76ca3a3de6bc9cfd5dd996337988))
* update prek hooks ([#741](https://github.com/travisghansen/hass-opnsense/issues/741)) ([33082d6](https://github.com/travisghansen/hass-opnsense/commit/33082d6c36101af7dd3fc507636707edccb9e8ee))


### Build System

* **deps-dev:** bump pytest-homeassistant-custom-component ([#754](https://github.com/travisghansen/hass-opnsense/issues/754)) ([3e7ed26](https://github.com/travisghansen/hass-opnsense/commit/3e7ed26c238bcf9347dbe320fdf07c2f3fc774bc))
* **deps-dev:** bump the python-dependencies group with 2 updates ([#748](https://github.com/travisghansen/hass-opnsense/issues/748)) ([fd7c2fa](https://github.com/travisghansen/hass-opnsense/commit/fd7c2fae6d9e268991f58c28f5fe09d6fab121fb))
* **deps-dev:** bump the python-dependencies group with 5 updates ([#753](https://github.com/travisghansen/hass-opnsense/issues/753)) ([3635628](https://github.com/travisghansen/hass-opnsense/commit/3635628e0f5569fa37ae93afbbb7820d06a44a32))
* **deps:** bump astral-sh/setup-uv from 10.1.0 to 10.2.0 ([#747](https://github.com/travisghansen/hass-opnsense/issues/747)) ([8652dde](https://github.com/travisghansen/hass-opnsense/commit/8652ddeda4a3e0c6857f5b0a4a56660721dea3c0))
* **deps:** bump py-cov-action/python-coverage-comment-action ([#746](https://github.com/travisghansen/hass-opnsense/issues/746)) ([b5a5b11](https://github.com/travisghansen/hass-opnsense/commit/b5a5b11aab86cd09acc6362a5c4fd576f2926100))


### Continuous Integration

* update prek autoupdate workflow ([#744](https://github.com/travisghansen/hass-opnsense/issues/744)) ([ebcc6b0](https://github.com/travisghansen/hass-opnsense/commit/ebcc6b057f71d0d8e0c89a5a8c7ad9df464f2fbd))

## [1.1.0](https://github.com/travisghansen/hass-opnsense/compare/v1.0.8...v1.1.0) (2026-09-13)


### Features

* Resolve device tracker hostnames from the ARP table ([#722](https://github.com/travisghansen/hass-opnsense/issues/722)) ([d93c540](https://github.com/travisghansen/hass-opnsense/commit/d93c5404d29d7a5e7bbed460dba2dcd0dfaed968))


### Bug Fixes

* Zero CPU usage sensor samples ([#728](https://github.com/travisghansen/hass-opnsense/issues/728)) ([21a9355](https://github.com/travisghansen/hass-opnsense/commit/21a9355bb14434f050c6767a7fbeaf9a05ef53b2))


### Miscellaneous Chores

* update prek hooks ([#723](https://github.com/travisghansen/hass-opnsense/issues/723)) ([aedc6f4](https://github.com/travisghansen/hass-opnsense/commit/aedc6f4bf815cb8776acef2dc84fd31c5e24c3fd))


### Continuous Integration

* Add back changelog generation ([#731](https://github.com/travisghansen/hass-opnsense/issues/731)) ([b6fc587](https://github.com/travisghansen/hass-opnsense/commit/b6fc587b41cd0db3906757b9e70856a0280502f2))
* make aiopnsense updates releasable ([#733](https://github.com/travisghansen/hass-opnsense/issues/733)) ([de0c506](https://github.com/travisghansen/hass-opnsense/commit/de0c506c04116ec383458f0b20e9f50bbbc7a15e))
* remove obsolete SHA-dispatched validation paths ([#734](https://github.com/travisghansen/hass-opnsense/issues/734)) ([d5a7faf](https://github.com/travisghansen/hass-opnsense/commit/d5a7faf6ef6ea3b285eb1483cc59c3cf126ff281))

<a id="v1.0.5"></a>
## [v1.0.5](https://github.com/travisghansen/hass-opnsense/releases/tag/v1.0.5) - 2026-08-09

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 📚 Documentation
* Add pydoclint documentation checks by [@Snuffy2](https://github.com/Snuffy2) in [#694](https://github.com/travisghansen/hass-opnsense/pull/694)
### 🎓 Code Quality
* test: streamline redundant test coverage by [@Snuffy2](https://github.com/Snuffy2) in [#696](https://github.com/travisghansen/hass-opnsense/pull/696)
### 🧰 Maintenance
* Bump aiopnsense to 1.1.7 by [@github-actions](https://github.com/github-actions)[bot] in [#695](https://github.com/travisghansen/hass-opnsense/pull/695)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v1.0.4...v1.0.5

[Changes][v1.0.5]


<a id="v1.0.4"></a>
## [v1.0.4](https://github.com/travisghansen/hass-opnsense/releases/tag/v1.0.4) - 2026-08-02

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* docs: fix parallel phrasing and introductory comma in README.md in [#673](https://github.com/travisghansen/hass-opnsense/pull/673)
* docs: fix GitHub brand capitalization and Title Case section headings in CONTRIBUTING.md  in [#672](https://github.com/travisghansen/hass-opnsense/pull/672)
* docs: fix Title Case section headings in AGENTS.md in [#674](https://github.com/travisghansen/hass-opnsense/pull/674)
### 🧰 Maintenance
* Update prek_autoupdate.yml by [@Snuffy2](https://github.com/Snuffy2) in [#685](https://github.com/travisghansen/hass-opnsense/pull/685)
* Update GitHub maintenance workflows by [@Snuffy2](https://github.com/Snuffy2) in [#690](https://github.com/travisghansen/hass-opnsense/pull/690)
* Bump aiopnsense to 1.1.6 by [@github-actions](https://github.com/github-actions)[bot] in [#691](https://github.com/travisghansen/hass-opnsense/pull/691)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v1.0.3...v1.0.4<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v1.0.4]


<a id="v1.0.3"></a>
## [v1.0.3](https://github.com/travisghansen/hass-opnsense/releases/tag/v1.0.3) - 2026-07-24

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### ✨ New Features
* Add privacy-safe OPNsense diagnostics by [@Snuffy2](https://github.com/Snuffy2) in [#668](https://github.com/travisghansen/hass-opnsense/pull/668)
### 🐛 Bug Fixes
* docs: fix default Device Tracker Scan Interval in README table by [@amir-rezaei](https://github.com/amir-rezaei) in [#670](https://github.com/travisghansen/hass-opnsense/pull/670)
* Allow migration without firewall privileges by [@Snuffy2](https://github.com/Snuffy2) in [#667](https://github.com/travisghansen/hass-opnsense/pull/667)

## New Contributors
* [@amir-rezaei](https://github.com/amir-rezaei) made their first contribution in [#670](https://github.com/travisghansen/hass-opnsense/pull/670)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v1.0.2...v1.0.3<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v1.0.3]


<a id="v1.0.2"></a>
## [v1.0.2](https://github.com/travisghansen/hass-opnsense/releases/tag/v1.0.2) - 2026-07-21

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### ✨ New Features
* Add live interface traffic sensors by [@Snuffy2](https://github.com/Snuffy2) in [#660](https://github.com/travisghansen/hass-opnsense/pull/660)
* Add NUT UPS monitoring sensors by [@Snuffy2](https://github.com/Snuffy2) in [#659](https://github.com/travisghansen/hass-opnsense/pull/659)
### 📚 Documentation
* Document aiopnsense granular API permissions by [@Snuffy2](https://github.com/Snuffy2) in [#658](https://github.com/travisghansen/hass-opnsense/pull/658)
### 🧰 Maintenance
* Bump aiopnsense to 1.1.4 by [@github-actions](https://github.com/github-actions)[bot] in [#663](https://github.com/travisghansen/hass-opnsense/pull/663)
* Bump aiopnsense to 1.1.5 by [@github-actions](https://github.com/github-actions)[bot] in [#664](https://github.com/travisghansen/hass-opnsense/pull/664)
### Other Changes
* Remove brittle test implementation assertions by [@Snuffy2](https://github.com/Snuffy2) in [#665](https://github.com/travisghansen/hass-opnsense/pull/665)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v1.0.1...v1.0.2<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v1.0.2]


<a id="v1.0.1"></a>
## [v1.0.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v1.0.1) - 2026-07-19

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### ✨ New Features
* Add independent CARP VIP entries by [@Snuffy2](https://github.com/Snuffy2) in [#656](https://github.com/travisghansen/hass-opnsense/pull/656)
* Add device ID replacement repair by [@Snuffy2](https://github.com/Snuffy2) in [#657](https://github.com/travisghansen/hass-opnsense/pull/657)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v1.0.0...v1.0.1<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v1.0.1]


<a id="v1.0.0"></a>
## [v1.0.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v1.0.0) - 2026-07-16

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

### This is a major code refactor and fully removes the embedded, legacy pyopnsense and moves to the external aiopnsense library

## Breaking Change for OPNsense Firmware < 26.1.1

For anyone using OPNsense Firmware < 26.1.1, Firewall and NAT Filter switches will be removed and are no longer supported. To regain Firewall and NAT Rule Switches, upgrade your OPNsense to Firmware 26.1.1+ and migrate to the updated Firewall Rules in OPNsense

## What's Changed
### ✨ New Features
* Remove bundled pyopnsense backend by [@Snuffy2](https://github.com/Snuffy2) in [#648](https://github.com/travisghansen/hass-opnsense/pull/648)
### 🐛 Bug Fixes
* Preserve shared devices during tracker cleanup by [@Snuffy2](https://github.com/Snuffy2) in [#644](https://github.com/travisghansen/hass-opnsense/pull/644)
* Use public ScannerEntity import by [@Snuffy2](https://github.com/Snuffy2) in [#652](https://github.com/travisghansen/hass-opnsense/pull/652)
### 🎓 Code Quality
* Use reusable prek autoupdate workflow by [@Snuffy2](https://github.com/Snuffy2) in [#639](https://github.com/travisghansen/hass-opnsense/pull/639)
* Run prek cleanup daily by [@Snuffy2](https://github.com/Snuffy2) in [#641](https://github.com/travisghansen/hass-opnsense/pull/641)
### 🧰 Maintenance
* Bump aiopnsense to 1.1.0 by [@github-actions](https://github.com/github-actions)[bot] in [#638](https://github.com/travisghansen/hass-opnsense/pull/638)
* Bump aiopnsense to 1.1.1 by [@github-actions](https://github.com/github-actions)[bot] in [#646](https://github.com/travisghansen/hass-opnsense/pull/646)
* Bump aiopnsense to 1.1.3 by [@github-actions](https://github.com/github-actions)[bot] in [#650](https://github.com/travisghansen/hass-opnsense/pull/650)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.7.4...v1.0.0<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v1.0.0]


<a id="v0.7.4"></a>
## [v0.7.4](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.7.4) - 2026-06-28

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Harden entity setup against malformed rows by [@Snuffy2](https://github.com/Snuffy2) in [#626](https://github.com/travisghansen/hass-opnsense/pull/626)
* Handle initial firmware probe timeouts by [@Snuffy2](https://github.com/Snuffy2) in [#628](https://github.com/travisghansen/hass-opnsense/pull/628)
### 🧰 Maintenance
* Bump aiopnsense to 1.0.15 by [@github-actions](https://github.com/github-actions)[bot] in [#632](https://github.com/travisghansen/hass-opnsense/pull/632)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.7.3...v0.7.4<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.7.4]


<a id="v0.7.3"></a>
## [v0.7.3](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.7.3) - 2026-06-21

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🧰 Maintenance
* Bump aiopnsense to 1.0.13 by [@github-actions](https://github.com/github-actions)[bot] in [#612](https://github.com/travisghansen/hass-opnsense/pull/612)
* Bump aiopnsense to 1.0.14 by [@github-actions](https://github.com/github-actions)[bot] in [#614](https://github.com/travisghansen/hass-opnsense/pull/614)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.7.1...v0.7.3<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.7.3]


<a id="v0.7.1"></a>
## [v0.7.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.7.1) - 2026-06-20

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

### When OPNsense Firmware 26.7 is released, hass-opnsense will fully drop support for the opnsense plugin. hass-opnsense will remain compatible with Firmware >= 25.1, but with Firmware < 26.1.1, there will no longer be Firewall Rule switches.

## What's Changed
### ✨ New Features
* Add CARP maintenance mode switch by [@Snuffy2](https://github.com/Snuffy2) in [#607](https://github.com/travisghansen/hass-opnsense/pull/607)
* Add SMART disk sensors by [@Snuffy2](https://github.com/Snuffy2) in [#605](https://github.com/travisghansen/hass-opnsense/pull/605)
### 🐛 Bug Fixes
* Fix SMART device lookups and error handling by [@Snuffy2](https://github.com/Snuffy2) in [#610](https://github.com/travisghansen/hass-opnsense/pull/610)
### 🎓 Code Quality
* Add cleanup for prek autoupdate PRs by [@Snuffy2](https://github.com/Snuffy2) in [#599](https://github.com/travisghansen/hass-opnsense/pull/599)
* test: consolidate parameterized coverage by [@Snuffy2](https://github.com/Snuffy2) in [#601](https://github.com/travisghansen/hass-opnsense/pull/601)
* Align aiopnsense log level and add switch coverage by [@Snuffy2](https://github.com/Snuffy2) in [#609](https://github.com/travisghansen/hass-opnsense/pull/609)
### 🧰 Maintenance
* Bump aiopnsense to 1.0.10 by [@github-actions](https://github.com/github-actions)[bot] in [#600](https://github.com/travisghansen/hass-opnsense/pull/600)
* Bump aiopnsense to 1.0.11 by [@github-actions](https://github.com/github-actions)[bot] in [#606](https://github.com/travisghansen/hass-opnsense/pull/606)
* Bump aiopnsense to 1.0.12 by [@github-actions](https://github.com/github-actions)[bot] in [#611](https://github.com/travisghansen/hass-opnsense/pull/611)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.7.0...v0.7.1<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.7.1]


<a id="v0.7.0"></a>
## [v0.7.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.7.0) - 2026-05-29

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

### When OPNsense Firmware 26.7 is released, hass-opnsense will fully drop support for the opnsense plugin. hass-opnsense will remain compatible with Firmware >= 25.1, but with Firmware < 26.1.1, there will no longer be Firewall Rule switches.

## What's Changed
### 🐛 Bug Fixes
* Add interface enabled state sensors by [@Snuffy2](https://github.com/Snuffy2) in [#594](https://github.com/travisghansen/hass-opnsense/pull/594)
* Harden Kea DHCP lease sensor null payload handling by [@Snuffy2](https://github.com/Snuffy2) in [#595](https://github.com/travisghansen/hass-opnsense/pull/595)
* Fix aiopnsense pin update workflow by [@Snuffy2](https://github.com/Snuffy2) in [#597](https://github.com/travisghansen/hass-opnsense/pull/597)
### 🎓 Code Quality
* Fix lint and typing for updated pyproject by [@Snuffy2](https://github.com/Snuffy2) in [#596](https://github.com/travisghansen/hass-opnsense/pull/596)
### 🧰 Maintenance
* Bump aiopnsense to 1.0.9 by [@github-actions](https://github.com/github-actions)[bot] in [#598](https://github.com/travisghansen/hass-opnsense/pull/598)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.7...v0.7.0<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.7.0]


<a id="v0.6.7"></a>
## [v0.6.7](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.7) - 2026-04-15

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Fix aiopnsense snake_case issue by [@Snuffy2](https://github.com/Snuffy2) in [#582](https://github.com/travisghansen/hass-opnsense/pull/582)
### 🚀 Enhancements
* Include DNS errors with Invalid URL on Config by [@Snuffy2](https://github.com/Snuffy2) in [#583](https://github.com/travisghansen/hass-opnsense/pull/583)
### 🧰 Maintenance
* GitHub Action Cleanup by [@Snuffy2](https://github.com/Snuffy2) in [#580](https://github.com/travisghansen/hass-opnsense/pull/580)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.6...v0.6.7<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.7]


<a id="v0.6.6"></a>
## [v0.6.6](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.6) - 2026-04-15

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Fix Granular Sync Typo by [@Snuffy2](https://github.com/Snuffy2) in [#569](https://github.com/travisghansen/hass-opnsense/pull/569)
* Refactor plugin check by [@Snuffy2](https://github.com/Snuffy2) in [#574](https://github.com/travisghansen/hass-opnsense/pull/574)
### 🎓 Code Quality
* Change to prek.toml by [@Snuffy2](https://github.com/Snuffy2) in [#579](https://github.com/travisghansen/hass-opnsense/pull/579)
### 🧰 Maintenance
* Bump aiopnsense to 1.0.8 by [@github-actions](https://github.com/github-actions)[bot] in [#562](https://github.com/travisghansen/hass-opnsense/pull/562)
* Create lock_closed_issues.yml by [@Snuffy2](https://github.com/Snuffy2) in [#571](https://github.com/travisghansen/hass-opnsense/pull/571)
* Update lock_closed_issues.yml by [@Snuffy2](https://github.com/Snuffy2) in [#572](https://github.com/travisghansen/hass-opnsense/pull/572)
* Update lock_closed_issues.yml by [@Snuffy2](https://github.com/Snuffy2) in [#573](https://github.com/travisghansen/hass-opnsense/pull/573)
* Update update_aiopnsense_manifest.yml by [@Snuffy2](https://github.com/Snuffy2) in [#570](https://github.com/travisghansen/hass-opnsense/pull/570)
* Add prek autoupdate GitHub Action by [@Snuffy2](https://github.com/Snuffy2) in [#575](https://github.com/travisghansen/hass-opnsense/pull/575)
* Fix prek autoupdate by [@Snuffy2](https://github.com/Snuffy2) in [#576](https://github.com/travisghansen/hass-opnsense/pull/576)
### Other Changes
* Update Exception Names by [@Snuffy2](https://github.com/Snuffy2) in [#568](https://github.com/travisghansen/hass-opnsense/pull/568)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.5...v0.6.6<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.6]


<a id="v0.6.5"></a>
## [v0.6.5](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.5) - 2026-04-01

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Fix CARP Sensors by [@Snuffy2](https://github.com/Snuffy2) in [#551](https://github.com/travisghansen/hass-opnsense/pull/551)
* Refine CARP Sensors by [@Snuffy2](https://github.com/Snuffy2) in [#558](https://github.com/travisghansen/hass-opnsense/pull/558)
### 🧰 Maintenance
* Update release GitHub Action by [@Snuffy2](https://github.com/Snuffy2) in [#550](https://github.com/travisghansen/hass-opnsense/pull/550)
* Update aiopnsense Github Action by [@Snuffy2](https://github.com/Snuffy2) in [#554](https://github.com/travisghansen/hass-opnsense/pull/554)
* Update aiopnsense Github Action by [@Snuffy2](https://github.com/Snuffy2) in [#556](https://github.com/travisghansen/hass-opnsense/pull/556)
* chore(deps): bump aiopnsense to 1.0.4 by [@github-actions](https://github.com/github-actions)[bot] in [#557](https://github.com/travisghansen/hass-opnsense/pull/557)
* Update aiopnsense GitHub action by [@Snuffy2](https://github.com/Snuffy2) in [#561](https://github.com/travisghansen/hass-opnsense/pull/561)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.4...v0.6.5<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.5]


<a id="v0.6.4"></a>
## [v0.6.4](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.4) - 2026-03-27

<h3>OPNsense Minimum Firmware Required: 25.1</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p>### Note

The minimum version of hass-opnsense will be pushed relatively quickly over the next few months. The plan is that whenever OPNsense Firmware 26.7 is released, that becomes the recommended version and 26.1 becomes the minimum version.

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Use aiopnsense for 26.1.1+ by [@Snuffy2](https://github.com/Snuffy2) in [#539](https://github.com/travisghansen/hass-opnsense/pull/539)
* Bump minimum Firmware to 25.1 by [@Snuffy2](https://github.com/Snuffy2) in [#540](https://github.com/travisghansen/hass-opnsense/pull/540)
* Show aiopnsense version at startup by [@Snuffy2](https://github.com/Snuffy2) in [#542](https://github.com/travisghansen/hass-opnsense/pull/542)
### 📚 Documentation
* Update README.md by [@Snuffy2](https://github.com/Snuffy2) in [#545](https://github.com/travisghansen/hass-opnsense/pull/545)
### 🎓 Code Quality
* Change pre-commit to prek by [@Snuffy2](https://github.com/Snuffy2) in [#537](https://github.com/travisghansen/hass-opnsense/pull/537)
* Update docstrings to Google Style by [@Snuffy2](https://github.com/Snuffy2) in [#538](https://github.com/travisghansen/hass-opnsense/pull/538)
### 🧰 Maintenance
* Create aiopnsense update PR workflow by [@Snuffy2](https://github.com/Snuffy2) in [#543](https://github.com/travisghansen/hass-opnsense/pull/543)
### Other Changes
* Update AGENTS.md by [@Snuffy2](https://github.com/Snuffy2) in [#541](https://github.com/travisghansen/hass-opnsense/pull/541)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.3...v0.6.4<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.4]


<a id="v0.6.3"></a>
## [v0.6.3](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.3) - 2026-03-22

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 26.1+</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Improve Device Tracker UI by [@Snuffy2](https://github.com/Snuffy2) in [#527](https://github.com/travisghansen/hass-opnsense/pull/527)
### 🐛 Bug Fixes
* Handle if DHCP endpoints are unavailable by [@Snuffy2](https://github.com/Snuffy2) in [#533](https://github.com/travisghansen/hass-opnsense/pull/533)
### Other Changes
* Bump recommended OPNsense firmware to 26.1+ by [@Snuffy2](https://github.com/Snuffy2) in [#526](https://github.com/travisghansen/hass-opnsense/pull/526)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.2...v0.6.3<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.3]


<a id="v0.6.2"></a>
## [v0.6.2](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.2) - 2026-03-15

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### ✨ New Features
* Add vnStat Sensors by [@Snuffy2](https://github.com/Snuffy2) in [#514](https://github.com/travisghansen/hass-opnsense/pull/514)
* Implement speedtest via undocumented API by [@Snuffy2](https://github.com/Snuffy2) in [#520](https://github.com/travisghansen/hass-opnsense/pull/520)
* Add get_vntstat_metrics action by [@Snuffy2](https://github.com/Snuffy2) in [#523](https://github.com/travisghansen/hass-opnsense/pull/523)
### 🚀 Enhancements
* Implement plugin check to query api only for installed plugins by [@Snuffy2](https://github.com/Snuffy2) in [#518](https://github.com/travisghansen/hass-opnsense/pull/518)
* Refine vnStat Names by [@Snuffy2](https://github.com/Snuffy2) in [#521](https://github.com/travisghansen/hass-opnsense/pull/521)
* Simplify plugin check logic by [@Snuffy2](https://github.com/Snuffy2) in [#522](https://github.com/travisghansen/hass-opnsense/pull/522)
### 📚 Documentation
* Update Documentation by [@Snuffy2](https://github.com/Snuffy2) in [#524](https://github.com/travisghansen/hass-opnsense/pull/524)
### 🎓 Code Quality
* refactor(pyopnsense): split into multiple files by [@Snuffy2](https://github.com/Snuffy2) in [#512](https://github.com/travisghansen/hass-opnsense/pull/512)
* refactor/Move from MutableMapping to dict by [@Snuffy2](https://github.com/Snuffy2) in [#513](https://github.com/travisghansen/hass-opnsense/pull/513)
* Split test_pyopnsense by [@Snuffy2](https://github.com/Snuffy2) in [#515](https://github.com/travisghansen/hass-opnsense/pull/515)
* Standardize timezone function by [@Snuffy2](https://github.com/Snuffy2) in [#517](https://github.com/travisghansen/hass-opnsense/pull/517)
* Minor error refinement by [@Snuffy2](https://github.com/Snuffy2) in [#525](https://github.com/travisghansen/hass-opnsense/pull/525)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.1...v0.6.2<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.2]


<a id="v0.6.1"></a>
## [v0.6.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.1) - 2026-03-07

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Stop using plugin for 26.1.3+ by [@Snuffy2](https://github.com/Snuffy2) in [#509](https://github.com/travisghansen/hass-opnsense/pull/509)
### 🐛 Bug Fixes
* Ensure apply is called after toggling unbound blocklists by [@Snuffy2](https://github.com/Snuffy2) in [#502](https://github.com/travisghansen/hass-opnsense/pull/502)
* Fix excessive firmware checks by [@Snuffy2](https://github.com/Snuffy2) in [#510](https://github.com/travisghansen/hass-opnsense/pull/510)
### 📚 Documentation
* docs(pyopnsense): add NumPy-style docstrings for all methods by [@Snuffy2](https://github.com/Snuffy2) in [#506](https://github.com/travisghansen/hass-opnsense/pull/506)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.6.0...v0.6.1<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.1]


<a id="v0.6.0"></a>
## [v0.6.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.6.0) - 2026-02-08

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p>-

## Important Breaking Changes: Please Read

**If you are running OPNsense firmware < 26.1.1, existing Firewall and NAT switches will remain and the plugin will continue to work (if you were using it).**

With the addition of the Firewall and NAT Rules API in OPNsense 26.1.1 _**(note the extra .1)**_, the integration no longer needs to rely on the XMLRPC plugin for firewall and NAT rules and can now directly query the API. Additionally, with a future 26.1.x release, the plugin will [stop working altogether](https://github.com/opnsense/changelog/blob/5a6e7d3689da440e5eee6bcae9d5a2e679613917/community/26.1/26.1#L119).

When you update to hass-opnsense v0.6.0 and are running OPNsense 26.1.1+, the legacy NAT Outbound and NAT Port Forward rule switches will be removed. When the OPNsense plugin is removed, hass-opnsense will also remove the legacy Firewall Filter switches. **Before you remove the plugin, be sure to complete the [firewall migration](https://github.com/opnsense/changelog/blob/5a6e7d3689da440e5eee6bcae9d5a2e679613917/community/26.1/26.1#L123) in OPNsense.**

New, disabled switches will be added for new Firewall Rules, NAT Source Rules, NAT Destination Rules, NAT One to One Rules, and NAT NPTv6 Rules. *NAT Outbound Rule switches will no longer be supported in the integration until OPNsense adds them as an API.*

**Any Automations, Scripts, Dashboards, etc. using Firewall or NAT switches will need to be updated.**

## What's Changed
### 💥 Breaking Changes
* Implement new firewall api and deprecate plugin by [@Snuffy2](https://github.com/Snuffy2) in [#489](https://github.com/travisghansen/hass-opnsense/pull/489)
### 🚀 Enhancements
* Check for ISC DHCP plugin availability before querying for leases by [@Snuffy2](https://github.com/Snuffy2) in [#487](https://github.com/travisghansen/hass-opnsense/pull/487)
* Relax Unique ID logic by [@Snuffy2](https://github.com/Snuffy2) in [#493](https://github.com/travisghansen/hass-opnsense/pull/493)
### 🐛 Bug Fixes
* Show Floating for Firewall Rules and add Extra State Attr by [@Snuffy2](https://github.com/Snuffy2) in [#491](https://github.com/travisghansen/hass-opnsense/pull/491)
* Rename granular sync options by [@Snuffy2](https://github.com/Snuffy2) in [#492](https://github.com/travisghansen/hass-opnsense/pull/492)
* Handle when legacy firewall and nat rules are empty by [@Snuffy2](https://github.com/Snuffy2) in [#494](https://github.com/travisghansen/hass-opnsense/pull/494)
* Fix plugin check and plugin removal wording by [@Snuffy2](https://github.com/Snuffy2) in [#495](https://github.com/travisghansen/hass-opnsense/pull/495)
* Better handle naming Floating Firewall Rules by [@Snuffy2](https://github.com/Snuffy2) in [#496](https://github.com/travisghansen/hass-opnsense/pull/496)
* Shorten switch names by [@Snuffy2](https://github.com/Snuffy2) in [#497](https://github.com/travisghansen/hass-opnsense/pull/497)
### 📚 Documentation
* Update Documentation for Deprecating Plugin by [@Snuffy2](https://github.com/Snuffy2) in [#490](https://github.com/travisghansen/hass-opnsense/pull/490)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.5.0...v0.6.0
<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.6.0]


<a id="v0.5.0"></a>
## [v0.5.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.5.0) - 2025-12-08

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 💥 Breaking Changes
* Support extended blocklists by [@Snuffy2](https://github.com/Snuffy2) in [#471](https://github.com/travisghansen/hass-opnsense/pull/471)
  * For firmware >= 25.7.8, the previous Unbound Blocklist Switch will be replaced (need to manually delete it) by a separate switch per Unbound blocklist row.
### 🐛 Bug Fixes
* Fix pytest errors by [@Snuffy2](https://github.com/Snuffy2) in [#470](https://github.com/travisghansen/hass-opnsense/pull/470)
* Increase Device Tracker Consider Home max from 600 to 3600 seconds by [@Snuffy2](https://github.com/Snuffy2) in [#472](https://github.com/travisghansen/hass-opnsense/pull/472)
* Fix VPN Connected Client count by [@Snuffy2](https://github.com/Snuffy2) in [#473](https://github.com/travisghansen/hass-opnsense/pull/473)
### 🎓 Code Quality
* Standardize from patch to monkeypatch by [@Snuffy2](https://github.com/Snuffy2) in [#446](https://github.com/travisghansen/hass-opnsense/pull/446)
* Refine pre-commit, labels and pytest github action by [@Snuffy2](https://github.com/Snuffy2) in [#449](https://github.com/travisghansen/hass-opnsense/pull/449)
### Other Changes
* Change from copilot-instructions to AGENTS by [@Snuffy2](https://github.com/Snuffy2) in [#469](https://github.com/travisghansen/hass-opnsense/pull/469)
* Move requirements to pyproject.toml by [@Snuffy2](https://github.com/Snuffy2) in [#474](https://github.com/travisghansen/hass-opnsense/pull/474)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.8...v0.5.0<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.5.0]


<a id="v0.4.8"></a>
## [v0.4.8](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.8) - 2025-09-07

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Fix plugin check in config_flow by [@Snuffy2](https://github.com/Snuffy2) in [#433](https://github.com/travisghansen/hass-opnsense/pull/433)
* Replace deprecated asyncio.get_event_loop() by [@Snuffy2](https://github.com/Snuffy2) in [#436](https://github.com/travisghansen/hass-opnsense/pull/436)
### 📚 Documentation
* Show coverage on Readme by [@Snuffy2](https://github.com/Snuffy2) in [#441](https://github.com/travisghansen/hass-opnsense/pull/441)
### 🎓 Code Quality
* Unit and integration tests by [@Snuffy2](https://github.com/Snuffy2) in [#432](https://github.com/travisghansen/hass-opnsense/pull/432)
* Update pre-commit by [@Snuffy2](https://github.com/Snuffy2) in [#442](https://github.com/travisghansen/hass-opnsense/pull/442)
### 🧰 Maintenance
* Update linting CI by [@Snuffy2](https://github.com/Snuffy2) in [#443](https://github.com/travisghansen/hass-opnsense/pull/443)
* Fix pytest CI by [@Snuffy2](https://github.com/Snuffy2) in [#434](https://github.com/travisghansen/hass-opnsense/pull/434)
* Update Python caching in GitHub Actions by [@Snuffy2](https://github.com/Snuffy2) in [#435](https://github.com/travisghansen/hass-opnsense/pull/435)
* Update pytest CI checkout by [@Snuffy2](https://github.com/Snuffy2) in [#437](https://github.com/travisghansen/hass-opnsense/pull/437)
* Refine pytest CI comment by [@Snuffy2](https://github.com/Snuffy2) in [#438](https://github.com/travisghansen/hass-opnsense/pull/438)
* Replace pytest CI Comment Action by [@Snuffy2](https://github.com/Snuffy2) in [#439](https://github.com/travisghansen/hass-opnsense/pull/439)
* Refine pytest CI again by [@Snuffy2](https://github.com/Snuffy2) in [#440](https://github.com/travisghansen/hass-opnsense/pull/440)
* Split Requirements and Update GitHub Actions by [@Snuffy2](https://github.com/Snuffy2) in [#445](https://github.com/travisghansen/hass-opnsense/pull/445)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.7...v0.4.8<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.8]


<a id="v0.4.7"></a>
## [v0.4.7](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.7) - 2025-08-06

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Handle AttributeError: 'NoneType' object has no attribute 'items' by [@Snuffy2](https://github.com/Snuffy2) in [#423](https://github.com/travisghansen/hass-opnsense/pull/423)
* Check for snake case from config_flow by [@Snuffy2](https://github.com/Snuffy2) in [#424](https://github.com/travisghansen/hass-opnsense/pull/424)
### 📚 Documentation
* Update README.md by [@Snuffy2](https://github.com/Snuffy2) in [#420](https://github.com/travisghansen/hass-opnsense/pull/420)
### 🧰 Maintenance
* Update GitHub Actions by [@Snuffy2](https://github.com/Snuffy2) in [#421](https://github.com/travisghansen/hass-opnsense/pull/421)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.6...v0.4.7<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.7]


<a id="v0.4.6"></a>
## [v0.4.6](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.6) - 2025-08-02

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Clarify permission issues on initial setup by [@Snuffy2](https://github.com/Snuffy2) in [#417](https://github.com/travisghansen/hass-opnsense/pull/417)
* Fix when a firmware check triggers by [@Snuffy2](https://github.com/Snuffy2) in [#419](https://github.com/travisghansen/hass-opnsense/pull/419)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.5...v0.4.6<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.6]


<a id="v0.4.5"></a>
## [v0.4.5](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.5) - 2025-07-24

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Don't check Dnsmasq leases if < 25.1.7 by [@Snuffy2](https://github.com/Snuffy2) in [#414](https://github.com/travisghansen/hass-opnsense/pull/414)
### 🎓 Code Quality
* Log what function an error came from by [@Snuffy2](https://github.com/Snuffy2) in [#412](https://github.com/travisghansen/hass-opnsense/pull/412)
### Other Changes
* Handle snake case if 25.7+ by [@Snuffy2](https://github.com/Snuffy2) in [#413](https://github.com/travisghansen/hass-opnsense/pull/413)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.4...v0.4.5<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.5]


<a id="v0.4.4"></a>
## [v0.4.4](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.4) - 2025-07-17

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Add Dnsmasq leases by [@Snuffy2](https://github.com/Snuffy2) in [#403](https://github.com/travisghansen/hass-opnsense/pull/403)
* Add granular sync options by [@Snuffy2](https://github.com/Snuffy2) in [#398](https://github.com/travisghansen/hass-opnsense/pull/398)
### 🐛 Bug Fixes
* Revert "Change API calls from camel to snake case ([#394](https://github.com/travisghansen/hass-opnsense/issues/394))" by [@Snuffy2](https://github.com/Snuffy2) in [#400](https://github.com/travisghansen/hass-opnsense/pull/400)
* Restrict Dnsmasq leases to 25.1+ by [@Snuffy2](https://github.com/Snuffy2) in [#404](https://github.com/travisghansen/hass-opnsense/pull/404)
### 🎓 Code Quality
* Refine pyproject and requirements by [@Snuffy2](https://github.com/Snuffy2) in [#401](https://github.com/travisghansen/hass-opnsense/pull/401)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.3...v0.4.4<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.4]


<a id="v0.4.3"></a>
## [v0.4.3](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.3) - 2025-07-04

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Implement queueing by [@Snuffy2](https://github.com/Snuffy2) in [#392](https://github.com/travisghansen/hass-opnsense/pull/392)
### 🐛 Bug Fixes
* Update logic for triggering a firmware check by [@Snuffy2](https://github.com/Snuffy2) in [#393](https://github.com/travisghansen/hass-opnsense/pull/393)
### 🎓 Code Quality
* Change API calls from camel to snake case by [@Snuffy2](https://github.com/Snuffy2) in [#394](https://github.com/travisghansen/hass-opnsense/pull/394)
* Change code for exception type name by [@Snuffy2](https://github.com/Snuffy2) in [#396](https://github.com/travisghansen/hass-opnsense/pull/396)
* Change from hass.data to runtime_data by [@Snuffy2](https://github.com/Snuffy2) in [#397](https://github.com/travisghansen/hass-opnsense/pull/397)
### 🧰 Maintenance
* Update when GitHub Actions run by [@Snuffy2](https://github.com/Snuffy2) in [#390](https://github.com/travisghansen/hass-opnsense/pull/390)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.2...v0.4.3<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.3]


<a id="v0.4.2"></a>
## [v0.4.2](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.2) - 2025-06-29

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🐛 Bug Fixes
* Improve handling of opnsense datetime strings by [@Snuffy2](https://github.com/Snuffy2) in [#388](https://github.com/travisghansen/hass-opnsense/pull/388)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.1...v0.4.2<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.2]


<a id="v0.4.1"></a>
## [v0.4.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.1) - 2025-06-20

<h3>OPNsense Minimum Firmware Required: 24.7</h3><h4>OPNsense Recommended Firmware: 25.1</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🧰 Maintenance
* Fix Github release action by [@Snuffy2](https://github.com/Snuffy2) in [#386](https://github.com/travisghansen/hass-opnsense/pull/386)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.4.0...v0.4.1<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.4.1]


<a id="v0.4.0"></a>
## [v0.4.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.4.0) - 2025-06-19

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Improve update firmware by [@Snuffy2](https://github.com/Snuffy2) in [#383](https://github.com/travisghansen/hass-opnsense/pull/383)
* Bump minimum firmware versions by [@Snuffy2](https://github.com/Snuffy2) in [#384](https://github.com/travisghansen/hass-opnsense/pull/384)
### 🐛 Bug Fixes
* Fix system boot time calculation by [@eopo](https://github.com/eopo) in [#379](https://github.com/travisghansen/hass-opnsense/pull/379)
### 🧰 Maintenance
* Create merge_conflict_labeler.yml by [@Snuffy2](https://github.com/Snuffy2) in [#373](https://github.com/travisghansen/hass-opnsense/pull/373)

## New Contributors
* [@eopo](https://github.com/eopo) made their first contribution in [#379](https://github.com/travisghansen/hass-opnsense/pull/379)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.16...v0.4.0

[Changes][v0.4.0]


<a id="v0.3.16"></a>
## [v0.3.16](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.16) - 2025-02-19

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Re enable hassfest and move services text to translations by [@Snuffy2](https://github.com/Snuffy2) in [#370](https://github.com/travisghansen/hass-opnsense/pull/370)
### 🐛 Bug Fixes
* Handle changelog for plus releases by [@Snuffy2](https://github.com/Snuffy2) in [#367](https://github.com/travisghansen/hass-opnsense/pull/367)
### 🎓 Code Quality
* Increase get_from_stream debug logging by [@Snuffy2](https://github.com/Snuffy2) in [#371](https://github.com/travisghansen/hass-opnsense/pull/371)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.15...v0.3.16<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.16]


<a id="v0.3.15"></a>
## [v0.3.15](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.15) - 2025-01-18

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🚀 Enhancements
* Use GitHub for Firmware Changelog link by [@Snuffy2](https://github.com/Snuffy2) in [#364](https://github.com/travisghansen/hass-opnsense/pull/364)
### 🎓 Code Quality
* Add additional typing by [@Snuffy2](https://github.com/Snuffy2) in [#363](https://github.com/travisghansen/hass-opnsense/pull/363)
### 🧰 Maintenance
* Update .pre-commit-config.yaml by [@Snuffy2](https://github.com/Snuffy2) in [#362](https://github.com/travisghansen/hass-opnsense/pull/362)
* Update labels and release notes by [@Snuffy2](https://github.com/Snuffy2) in [#365](https://github.com/travisghansen/hass-opnsense/pull/365)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.14...v0.3.15<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.15]


<a id="v0.3.14"></a>
## [v0.3.14](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.14) - 2025-01-09

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🕷️ Bug Fixes 🕷️
* Fix single sequences being changed to strings by [@Snuffy2](https://github.com/Snuffy2) in [#359](https://github.com/travisghansen/hass-opnsense/pull/359)
### 🔧 Maintenance 🔧
* Incorporate the Commit that updates the version numbers into that release by [@Snuffy2](https://github.com/Snuffy2) in [#353](https://github.com/travisghansen/hass-opnsense/pull/353)
### Other Changes
* Enable McCabe complexity checking by [@Snuffy2](https://github.com/Snuffy2) in [#354](https://github.com/travisghansen/hass-opnsense/pull/354)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.13...v0.3.14<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.14]


<a id="v0.3.13"></a>
## [v0.3.13](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.13) - 2024-12-28

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* List granular permissions by [@V4ler1an](https://github.com/V4ler1an) and [@Snuffy2](https://github.com/Snuffy2) in [#349](https://github.com/travisghansen/hass-opnsense/pull/349)
### 🕷️ Bug Fixes 🕷️
* Allow unsafe cookies for Private/Internal IPs by [@Snuffy2](https://github.com/Snuffy2) in [#348](https://github.com/travisghansen/hass-opnsense/pull/348)
* Improve Get Certificates function by [@Snuffy2](https://github.com/Snuffy2) in [#351](https://github.com/travisghansen/hass-opnsense/pull/351)
### Other Changes
* Implement pre-commit, pyproject, ruff, mypy by [@Snuffy2](https://github.com/Snuffy2) in [#341](https://github.com/travisghansen/hass-opnsense/pull/341)
* mypy and config_flow fix by [@Snuffy2](https://github.com/Snuffy2) in [#347](https://github.com/travisghansen/hass-opnsense/pull/347)
* Further linting/formatting fixes by [@Snuffy2](https://github.com/Snuffy2) in [#352](https://github.com/travisghansen/hass-opnsense/pull/352)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.12...v0.3.13<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.13]


<a id="v0.3.12"></a>
## [v0.3.12](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.12) - 2024-12-06

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Change user_input in Config Flow to use get by [@Snuffy2](https://github.com/Snuffy2) in [#334](https://github.com/travisghansen/hass-opnsense/pull/334)
* Add debug logging to config_flow by [@Snuffy2](https://github.com/Snuffy2) in [#336](https://github.com/travisghansen/hass-opnsense/pull/336)
### 🕷️ Bug Fixes 🕷️
* Throw ClientResponseError for HTTP Status Errors 4xx by [@Snuffy2](https://github.com/Snuffy2) in [#333](https://github.com/travisghansen/hass-opnsense/pull/333)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.11...v0.3.12<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.12]


<a id="v0.3.11"></a>
## [v0.3.11](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.11) - 2024-11-28

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🕷️ Bug Fixes 🕷️
* Fix version update of const.py by [@Snuffy2](https://github.com/Snuffy2) in [#331](https://github.com/travisghansen/hass-opnsense/pull/331)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.10...v0.3.11<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.11]


<a id="v0.3.10"></a>
## [v0.3.10](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.10) - 2024-11-26

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Add reconfigure by [@Snuffy2](https://github.com/Snuffy2) in [#325](https://github.com/travisghansen/hass-opnsense/pull/325)
* Alias Toggle Action/Service by [@Snuffy2](https://github.com/Snuffy2) in [#326](https://github.com/travisghansen/hass-opnsense/pull/326)
* Show repair and shutdown integration if new device id detected by [@Snuffy2](https://github.com/Snuffy2) in [#327](https://github.com/travisghansen/hass-opnsense/pull/327)
### 🕷️ Bug Fixes 🕷️
* Change firmware endpoint and handle non-SemVer firware by [@Snuffy2](https://github.com/Snuffy2) in [#324](https://github.com/travisghansen/hass-opnsense/pull/324)
### Other Changes
* Handle edge TypeError: argument of type 'NoneType' is not iterable errors by [@Snuffy2](https://github.com/Snuffy2) in [#314](https://github.com/travisghansen/hass-opnsense/pull/314)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.9...v0.3.10<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.10]


<a id="v0.3.9"></a>
## [v0.3.9](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.9) - 2024-11-01

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🕷️ Bug Fixes 🕷️
* Revert device class duration for Gateway sensors by [@Snuffy2](https://github.com/Snuffy2) in [#306](https://github.com/travisghansen/hass-opnsense/pull/306)
* Fix intermittent get_notices issue by [@Snuffy2](https://github.com/Snuffy2) in [#307](https://github.com/travisghansen/hass-opnsense/pull/307)
### Other Changes
* Minor sensor cleanup by [@Snuffy2](https://github.com/Snuffy2) in [#308](https://github.com/travisghansen/hass-opnsense/pull/308)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.8...v0.3.9<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.9]


<a id="v0.3.8"></a>
## [v0.3.8](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.8) - 2024-10-27

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Add additional details to Interfaces by [@Snuffy2](https://github.com/Snuffy2) in [#280](https://github.com/travisghansen/hass-opnsense/pull/280)
* Manually add MAC addresses as Device Trackers by [@Snuffy2](https://github.com/Snuffy2) in [#281](https://github.com/travisghansen/hass-opnsense/pull/281)
* Improve firmware check by [@Snuffy2](https://github.com/Snuffy2) in [#288](https://github.com/travisghansen/hass-opnsense/pull/288)
* VPN connected instance indicators and fixing OpenVPN server logic by [@Snuffy2](https://github.com/Snuffy2) in [#292](https://github.com/travisghansen/hass-opnsense/pull/292)
* Create Certificate Sensor by [@Snuffy2](https://github.com/Snuffy2) in [#294](https://github.com/travisghansen/hass-opnsense/pull/294)
* Further OpenVPN Server Refinements by [@Snuffy2](https://github.com/Snuffy2) in [#297](https://github.com/travisghansen/hass-opnsense/pull/297)
* Generate Captive Portal Vouchers Action by [@Snuffy2](https://github.com/Snuffy2) in [#302](https://github.com/travisghansen/hass-opnsense/pull/302)
* Further VPN Refinements by [@Snuffy2](https://github.com/Snuffy2) in [#300](https://github.com/travisghansen/hass-opnsense/pull/300)
* Kill States Action by [@Snuffy2](https://github.com/Snuffy2) in [#304](https://github.com/travisghansen/hass-opnsense/pull/304)
### 🕷️ Bug Fixes 🕷️
* Fix OpenVPN Client Error in v0.3.8-beta.1 by [@Snuffy2](https://github.com/Snuffy2) in [#293](https://github.com/travisghansen/hass-opnsense/pull/293)
* Change from tzinfo to utcoffset by [@Snuffy2](https://github.com/Snuffy2) in [#298](https://github.com/travisghansen/hass-opnsense/pull/298)
* Fix more timezone issues by [@Snuffy2](https://github.com/Snuffy2) in [#301](https://github.com/travisghansen/hass-opnsense/pull/301)
### Other Changes
* Create LICENSE by [@Snuffy2](https://github.com/Snuffy2) in [#286](https://github.com/travisghansen/hass-opnsense/pull/286)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.7...v0.3.8<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.8]


<a id="v0.3.7"></a>
## [v0.3.7](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.7) - 2024-10-20

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Add Wireguard. OpenVPN Sensor Enhancements. VPN Switches. by [@Snuffy2](https://github.com/Snuffy2) in [#271](https://github.com/travisghansen/hass-opnsense/pull/271)
* Move interfaces, gateways, and openvpn out of telemetry by [@Snuffy2](https://github.com/Snuffy2) in [#258](https://github.com/travisghansen/hass-opnsense/pull/258)
* Create Reload Interface Action by [@Snuffy2](https://github.com/Snuffy2) in [#276](https://github.com/travisghansen/hass-opnsense/pull/276)
* Sensor Device Class, Unit, and Icon Updates by [@Snuffy2](https://github.com/Snuffy2) in [#272](https://github.com/travisghansen/hass-opnsense/pull/272)
* Additional Sensor Default Tweaks by [@Snuffy2](https://github.com/Snuffy2) in [#273](https://github.com/travisghansen/hass-opnsense/pull/273)
* Migrate and rename filesystem sensors by [@Snuffy2](https://github.com/Snuffy2) in [#262](https://github.com/travisghansen/hass-opnsense/pull/262)
* Switch icon enhancements by [@Snuffy2](https://github.com/Snuffy2) in [#270](https://github.com/travisghansen/hass-opnsense/pull/270)
* Add all active Kea interfaces to DHCP Leases by [@Snuffy2](https://github.com/Snuffy2) in [#268](https://github.com/travisghansen/hass-opnsense/pull/268)
* Move Carp Interfaces to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#275](https://github.com/travisghansen/hass-opnsense/pull/275)
* Remove OpenVPN connected_client_count Sensor by [@Snuffy2](https://github.com/Snuffy2) in [#278](https://github.com/travisghansen/hass-opnsense/pull/278)
### 🕷️ Bug Fixes 🕷️
* Fixed OpenVPN related sensors ([#264](https://github.com/travisghansen/hass-opnsense/issues/264)) by [@jesmak](https://github.com/jesmak) in [#265](https://github.com/travisghansen/hass-opnsense/pull/265)
* Fix device_tracker Presence by [@Snuffy2](https://github.com/Snuffy2) in [#266](https://github.com/travisghansen/hass-opnsense/pull/266)
* Fix making entities unavailable by [@Snuffy2](https://github.com/Snuffy2) in [#269](https://github.com/travisghansen/hass-opnsense/pull/269)

## New Contributors
* [@jesmak](https://github.com/jesmak) made their first contribution in [#265](https://github.com/travisghansen/hass-opnsense/pull/265)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.6...v0.3.7<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.7]


<a id="v0.3.6"></a>
## [v0.3.6](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.6) - 2024-10-14

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Improve some more Error Handling by [@Snuffy2](https://github.com/Snuffy2) in [#257](https://github.com/travisghansen/hass-opnsense/pull/257)
* Remove concurrency from coordinator by [@Snuffy2](https://github.com/Snuffy2) in [#256](https://github.com/travisghansen/hass-opnsense/pull/256)
### 🕷️ Bug Fixes 🕷️
* Fix TypeError in device_tracker by [@Snuffy2](https://github.com/Snuffy2) in [#255](https://github.com/travisghansen/hass-opnsense/pull/255)
* Handle migration errors by [@Snuffy2](https://github.com/Snuffy2) in [#260](https://github.com/travisghansen/hass-opnsense/pull/260)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.5...v0.3.6<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.6]


<a id="v0.3.5"></a>
## [v0.3.5](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.5) - 2024-10-10

<h3>OPNsense Minimum Firmware Required: 24.1</h3><h4>OPNsense Recommended Firmware: 24.7</h4><p><!-- Release notes generated using configuration in .github/release.yml at main -->

## ATTENTION: We need debug logs from those with CARP Interfaces! [See this discussion for details.](https://github.com/travisghansen/hass-opnsense/discussions/250)

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Change unique device ID to lowest MAC address by [@Snuffy2](https://github.com/Snuffy2) in [#227](https://github.com/travisghansen/hass-opnsense/pull/227)
* Move get_carp_status to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#232](https://github.com/travisghansen/hass-opnsense/pull/232)
* DHCP Leases sensors by [@Snuffy2](https://github.com/Snuffy2) in [#236](https://github.com/travisghansen/hass-opnsense/pull/236)
### 🕷️ Bug Fixes 🕷️
* Fix update firmware by [@Snuffy2](https://github.com/Snuffy2) in [#230](https://github.com/travisghansen/hass-opnsense/pull/230)
* Refine Device ID Discrepancy Logging by [@Snuffy2](https://github.com/Snuffy2) in [#234](https://github.com/travisghansen/hass-opnsense/pull/234)
* Restart unbound on blocklist toggle by [@Snuffy2](https://github.com/Snuffy2) in [#241](https://github.com/travisghansen/hass-opnsense/pull/241)
* DHCP Lease Sensors fixes by [@Snuffy2](https://github.com/Snuffy2) in [#238](https://github.com/travisghansen/hass-opnsense/pull/238)
* More graceful error handling by [@Snuffy2](https://github.com/Snuffy2) in [#245](https://github.com/travisghansen/hass-opnsense/pull/245)
### Other Changes
* Add debug logging for Carp Interfaces by [@Snuffy2](https://github.com/Snuffy2) in [#231](https://github.com/travisghansen/hass-opnsense/pull/231)
* Logging refinements by [@Snuffy2](https://github.com/Snuffy2) in [#244](https://github.com/travisghansen/hass-opnsense/pull/244)
* Turn down more debug logging by [@Snuffy2](https://github.com/Snuffy2) in [#247](https://github.com/travisghansen/hass-opnsense/pull/247)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.4...v0.3.5<p><i>For firmware versions below the minimum version, the integration will not permit new installations and existing installations will no longer start. Firmware versions below the recommended version will likely work but may have limited features and/or show errors in the logs.</i>

[Changes][v0.3.5]


<a id="v0.3.4"></a>
## [v0.3.4](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.4) - 2024-10-01

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Improve config_flow error handling by [@Snuffy2](https://github.com/Snuffy2) in [#225](https://github.com/travisghansen/hass-opnsense/pull/225)
### Other Changes
* Optimize entities final cleanup by [@Snuffy2](https://github.com/Snuffy2) in [#226](https://github.com/travisghansen/hass-opnsense/pull/226)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.3...v0.3.4

[Changes][v0.3.4]


<a id="v0.3.3"></a>
## [v0.3.3](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.3) - 2024-09-30

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Optimize Binary Sensors by [@Snuffy2](https://github.com/Snuffy2) in [#221](https://github.com/travisghansen/hass-opnsense/pull/221)
* Optimize Sensors by [@Snuffy2](https://github.com/Snuffy2) in [#222](https://github.com/travisghansen/hass-opnsense/pull/222)
* Optimize Update by [@Snuffy2](https://github.com/Snuffy2) in [#223](https://github.com/travisghansen/hass-opnsense/pull/223)
* Optimize Device Trackers by [@Snuffy2](https://github.com/Snuffy2) in [#224](https://github.com/travisghansen/hass-opnsense/pull/224)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.2...v0.3.3

[Changes][v0.3.3]


<a id="v0.3.2"></a>
## [v0.3.2](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.2) - 2024-09-28

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 💥 Breaking Change 💥
* Move OPNsense services functions to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#206](https://github.com/travisghansen/hass-opnsense/pull/206)
### 🎉 Enhancements & New Features 🎉
* Move HA services from entity level to platform level by [@Snuffy2](https://github.com/Snuffy2) in [#204](https://github.com/travisghansen/hass-opnsense/pull/204)
* Add Unbound Blocklist Switch by [@Snuffy2](https://github.com/Snuffy2) in [#210](https://github.com/travisghansen/hass-opnsense/pull/210)
* Sort Device Tracker Selector by [@Snuffy2](https://github.com/Snuffy2) in [#214](https://github.com/travisghansen/hass-opnsense/pull/214)
* Add concurrency to Coordinator by [@Snuffy2](https://github.com/Snuffy2) in [#218](https://github.com/travisghansen/hass-opnsense/pull/218)
* Optimize switches with concurrency and update logic by [@Snuffy2](https://github.com/Snuffy2) in [#219](https://github.com/travisghansen/hass-opnsense/pull/219)
### Other Changes
* Turn down Debug logging by [@Snuffy2](https://github.com/Snuffy2) in [#211](https://github.com/travisghansen/hass-opnsense/pull/211)
* Remove unused get_interfaces by [@Snuffy2](https://github.com/Snuffy2) in [#216](https://github.com/travisghansen/hass-opnsense/pull/216)

## New Contributors
* [@dependabot](https://github.com/dependabot) made their first contribution in [#213](https://github.com/travisghansen/hass-opnsense/pull/213)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.1...v0.3.2

[Changes][v0.3.2]


<a id="v0.3.1"></a>
## [v0.3.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.1) - 2024-09-22

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Improve sensor error handling by [@Snuffy2](https://github.com/Snuffy2) in [#207](https://github.com/travisghansen/hass-opnsense/pull/207)
### 🕷️ Bug Fixes 🕷️
* Fix switches to use async by [@Snuffy2](https://github.com/Snuffy2) in [#208](https://github.com/travisghansen/hass-opnsense/pull/208)
### Other Changes
* Remove unused methods - take 2 by [@Snuffy2](https://github.com/Snuffy2) in [#209](https://github.com/travisghansen/hass-opnsense/pull/209)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.3.0...v0.3.1

[Changes][v0.3.1]


<a id="v0.3.0"></a>
## [v0.3.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.3.0) - 2024-09-20

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Move get_system_info (except device_id) to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#196](https://github.com/travisghansen/hass-opnsense/pull/196)
* Update config_flow exception handling by [@Snuffy2](https://github.com/Snuffy2) in [#197](https://github.com/travisghansen/hass-opnsense/pull/197)
* Change get_arp_table to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#191](https://github.com/travisghansen/hass-opnsense/pull/191)
* Change send_wol to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#192](https://github.com/travisghansen/hass-opnsense/pull/192)
* Change system_halt and system_reboot to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#194](https://github.com/travisghansen/hass-opnsense/pull/194)
* Change notices functions to REST API by [@Snuffy2](https://github.com/Snuffy2) in [#203](https://github.com/travisghansen/hass-opnsense/pull/203)
### 🕷️ Bug Fixes 🕷️
* Handle potential AwesomeVersion errors by [@Snuffy2](https://github.com/Snuffy2) in [#189](https://github.com/travisghansen/hass-opnsense/pull/189)
### Other Changes
* Update README.md adding images by [@mkopnsrc](https://github.com/mkopnsrc) in [#185](https://github.com/travisghansen/hass-opnsense/pull/185)
* Pyopnsense and coordinator to async by [@Snuffy2](https://github.com/Snuffy2) in [#187](https://github.com/travisghansen/hass-opnsense/pull/187)
* Remove unused functions by [@Snuffy2](https://github.com/Snuffy2) in [#202](https://github.com/travisghansen/hass-opnsense/pull/202)
* Update all coordinator references by [@Snuffy2](https://github.com/Snuffy2) in [#201](https://github.com/travisghansen/hass-opnsense/pull/201)

## New Contributors
* [@mkopnsrc](https://github.com/mkopnsrc) made their first contribution in [#185](https://github.com/travisghansen/hass-opnsense/pull/185)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.2.1...v0.3.0

[Changes][v0.3.0]


<a id="v0.2.1"></a>
## [v0.2.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.2.1) - 2024-09-10

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🎉 Enhancements & New Features 🎉
* Feature: Add CPU Usage and remove CPU Frequency entities by [@Snuffy2](https://github.com/Snuffy2) in [#169](https://github.com/travisghansen/hass-opnsense/pull/169)
* Feature: Add Temperature Sensors by [@Snuffy2](https://github.com/Snuffy2) in [#168](https://github.com/travisghansen/hass-opnsense/pull/168)
### 🕷️ Bug Fixes 🕷️
* Add back support for OPNsense 24.1 by [@Snuffy2](https://github.com/Snuffy2) in [#173](https://github.com/travisghansen/hass-opnsense/pull/173)
### Other Changes
* Update get and post to handle response status by [@Snuffy2](https://github.com/Snuffy2) in [#164](https://github.com/travisghansen/hass-opnsense/pull/164)
* Create HA issue if OPNsense Firmware below min version by [@Snuffy2](https://github.com/Snuffy2) in [#178](https://github.com/travisghansen/hass-opnsense/pull/178)


**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.2.0...v0.2.1

[Changes][v0.2.1]


<a id="v0.2.0"></a>
## [v0.2.0 - Use the REST API for Telemetry](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.2.0) - 2024-09-07

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
## :boom: Breaking Change :boom:
* Use the REST API for Telemetry by [@Snuffy2](https://github.com/Snuffy2) in [#147](https://github.com/travisghansen/hass-opnsense/pull/147)
  * Requires that the OPNSense user has __admin__ permissions. See the Readme for details
  * OpenVPN Entities will be renamed and the old ones will need to be manually removed
  * `CPU Frequency Current` will always be _Unavailable_ for now and will likely be removed in a future version 
### :bug: Bug Fixes :bug:
* Fix pfstates access issues and readme update on permissions by [@Snuffy2](https://github.com/Snuffy2) in [#149](https://github.com/travisghansen/hass-opnsense/pull/149)
* Fix swap memory permission and gracefully handle permission errors by [@Snuffy2](https://github.com/Snuffy2) in [#150](https://github.com/travisghansen/hass-opnsense/pull/150)
* Revert instance entity naming by [@Snuffy2](https://github.com/Snuffy2) in [#151](https://github.com/travisghansen/hass-opnsense/pull/151)
* Don't show error if OpenVPN isn't used by [@Snuffy2](https://github.com/Snuffy2) in [#154](https://github.com/travisghansen/hass-opnsense/pull/154)
* Rename interfaces (take 2) by [@Snuffy2](https://github.com/Snuffy2) in [#155](https://github.com/travisghansen/hass-opnsense/pull/155)
### :wrench: Maintenance :wrench:
* Update GitHub Actions by [@Snuffy2](https://github.com/Snuffy2) in [#156](https://github.com/travisghansen/hass-opnsense/pull/156)
* Auto Label PRs and Update Changelog by [@Snuffy2](https://github.com/Snuffy2) in [#159](https://github.com/travisghansen/hass-opnsense/pull/159)

## New Contributors
* [@Snuffy2](https://github.com/Snuffy2) made their first contribution in [#147](https://github.com/travisghansen/hass-opnsense/pull/147)

**Full Changelog**: https://github.com/travisghansen/hass-opnsense/compare/v0.1.21...v0.2.0

[Changes][v0.2.0]


<a id="v0.1.22"></a>
## [v0.1.22](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.22) - 2024-09-04



[Changes][v0.1.22]


<a id="v0.1.21"></a>
## [v0.1.21](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.21) - 2024-03-18



[Changes][v0.1.21]


<a id="v0.1.20"></a>
## [v0.1.20](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.20) - 2024-02-17



[Changes][v0.1.20]


<a id="v0.1.19"></a>
## [v0.1.19](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.19) - 2024-02-17



[Changes][v0.1.19]


<a id="v0.1.18"></a>
## [v0.1.18](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.18) - 2024-02-16



[Changes][v0.1.18]


<a id="v0.1.17"></a>
## [v0.1.17](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.17) - 2024-02-12



[Changes][v0.1.17]


<a id="v0.1.16"></a>
## [v0.1.16](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.16) - 2023-04-30

## v0.1.16

Released 2023-04-30

- minor fixes
- support for hass 2023.5

[Changes][v0.1.16]


<a id="v0.1.15"></a>
## [v0.1.15](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.15) - 2023-03-21

Released 2023-03-21

- temporary workaround for removal of `openvpn_get_active_servers()` in `23.1.4`


[Changes][v0.1.15]


<a id="v0.1.14"></a>
## [v0.1.14](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.14) - 2023-02-19

Released 2023-02-19

- update deprecated syntax (`exec_command()` replaced by `shell_safe()` in `23.1.1`)

[Changes][v0.1.14]


<a id="v0.1.13"></a>
## [v0.1.13](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.13) - 2023-01-30



[Changes][v0.1.13]


<a id="v0.1.12"></a>
## [v0.1.12](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.12) - 2023-01-30



[Changes][v0.1.12]


<a id="v0.1.11"></a>
## [v0.1.11](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.11) - 2023-01-30



[Changes][v0.1.11]


<a id="v0.1.10"></a>
## [v0.1.10](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.10) - 2023-01-30



[Changes][v0.1.10]


<a id="v0.1.9"></a>
## [v0.1.9](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.9) - 2023-01-22



[Changes][v0.1.9]


<a id="v0.1.8"></a>
## [v0.1.8](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.8) - 2023-01-18



[Changes][v0.1.8]


<a id="v0.1.7"></a>
## [v0.1.7](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.7) - 2023-01-16



[Changes][v0.1.7]


<a id="v0.1.6"></a>
## [v0.1.6](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.6) - 2023-01-16



[Changes][v0.1.6]


<a id="v0.1.5"></a>
## [v0.1.5](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.5) - 2022-08-18



[Changes][v0.1.5]


<a id="v0.1.4"></a>
## [v0.1.4](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.4) - 2022-08-18



[Changes][v0.1.4]


<a id="v0.1.3"></a>
## [v0.1.3](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.3) - 2022-08-17



[Changes][v0.1.3]


<a id="v0.1.2"></a>
## [v0.1.2](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.2) - 2022-08-01



[Changes][v0.1.2]


<a id="v0.1.1"></a>
## [v0.1.1](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.1) - 2022-07-11



[Changes][v0.1.1]


<a id="v0.1.0"></a>
## [v0.1.0](https://github.com/travisghansen/hass-opnsense/releases/tag/v0.1.0) - 2022-07-09



[Changes][v0.1.0]


[v1.0.5]: https://github.com/travisghansen/hass-opnsense/compare/v1.0.4...v1.0.5
[v1.0.4]: https://github.com/travisghansen/hass-opnsense/compare/v1.0.3...v1.0.4
[v1.0.3]: https://github.com/travisghansen/hass-opnsense/compare/v1.0.2...v1.0.3
[v1.0.2]: https://github.com/travisghansen/hass-opnsense/compare/v1.0.1...v1.0.2
[v1.0.1]: https://github.com/travisghansen/hass-opnsense/compare/v1.0.0...v1.0.1
[v1.0.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.7.4...v1.0.0
[v0.7.4]: https://github.com/travisghansen/hass-opnsense/compare/v0.7.3...v0.7.4
[v0.7.3]: https://github.com/travisghansen/hass-opnsense/compare/v0.7.1...v0.7.3
[v0.7.1]: https://github.com/travisghansen/hass-opnsense/compare/v0.7.0...v0.7.1
[v0.7.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.7...v0.7.0
[v0.6.7]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.6...v0.6.7
[v0.6.6]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.5...v0.6.6
[v0.6.5]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.4...v0.6.5
[v0.6.4]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.3...v0.6.4
[v0.6.3]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.2...v0.6.3
[v0.6.2]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.1...v0.6.2
[v0.6.1]: https://github.com/travisghansen/hass-opnsense/compare/v0.6.0...v0.6.1
[v0.6.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.5.0...v0.6.0
[v0.5.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.8...v0.5.0
[v0.4.8]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.7...v0.4.8
[v0.4.7]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.6...v0.4.7
[v0.4.6]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.5...v0.4.6
[v0.4.5]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.4...v0.4.5
[v0.4.4]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.3...v0.4.4
[v0.4.3]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.2...v0.4.3
[v0.4.2]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.1...v0.4.2
[v0.4.1]: https://github.com/travisghansen/hass-opnsense/compare/v0.4.0...v0.4.1
[v0.4.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.16...v0.4.0
[v0.3.16]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.15...v0.3.16
[v0.3.15]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.14...v0.3.15
[v0.3.14]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.13...v0.3.14
[v0.3.13]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.12...v0.3.13
[v0.3.12]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.11...v0.3.12
[v0.3.11]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.10...v0.3.11
[v0.3.10]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.9...v0.3.10
[v0.3.9]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.8...v0.3.9
[v0.3.8]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.7...v0.3.8
[v0.3.7]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.6...v0.3.7
[v0.3.6]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.5...v0.3.6
[v0.3.5]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.4...v0.3.5
[v0.3.4]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.3...v0.3.4
[v0.3.3]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.2...v0.3.3
[v0.3.2]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.1...v0.3.2
[v0.3.1]: https://github.com/travisghansen/hass-opnsense/compare/v0.3.0...v0.3.1
[v0.3.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.2.1...v0.3.0
[v0.2.1]: https://github.com/travisghansen/hass-opnsense/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.22...v0.2.0
[v0.1.22]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.21...v0.1.22
[v0.1.21]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.20...v0.1.21
[v0.1.20]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.19...v0.1.20
[v0.1.19]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.18...v0.1.19
[v0.1.18]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.17...v0.1.18
[v0.1.17]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.16...v0.1.17
[v0.1.16]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.15...v0.1.16
[v0.1.15]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.14...v0.1.15
[v0.1.14]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.13...v0.1.14
[v0.1.13]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.12...v0.1.13
[v0.1.12]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.11...v0.1.12
[v0.1.11]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.10...v0.1.11
[v0.1.10]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.9...v0.1.10
[v0.1.9]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.8...v0.1.9
[v0.1.8]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.7...v0.1.8
[v0.1.7]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.6...v0.1.7
[v0.1.6]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.5...v0.1.6
[v0.1.5]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.4...v0.1.5
[v0.1.4]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.3...v0.1.4
[v0.1.3]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.2...v0.1.3
[v0.1.2]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.1...v0.1.2
[v0.1.1]: https://github.com/travisghansen/hass-opnsense/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/travisghansen/hass-opnsense/tree/v0.1.0

<!-- Generated by https://github.com/rhysd/changelog-from-release v3.9.1 -->
