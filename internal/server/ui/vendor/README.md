# Vendored browser libraries

The UI has no build step and the engine serves everything itself, so the
libraries the dashboards need are checked in here as released and served
from `/static/vendor/`. They are the only third-party code in the UI; the
Go side stays on the standard library plus `golang.org/x`.

| File | Project | Version | License | SHA-256 |
|---|---|---|---|---|
| `echarts.min.js` | [Apache ECharts](https://echarts.apache.org) | 6.1.0 | Apache-2.0 (`LICENSE-echarts`) | `b66b25aeb4df84e33199dc21694014d336d222cbd9deb0e5a7c14bd6aa0d0fd0` |
| `gridstack-all.js` | [GridStack](https://gridstackjs.com) | 14.1.0 | MIT (`LICENSE-gridstack`) | `e12690e8e671d752c8007993967830e6a4b8bcfb2787ac85d1100dff765460b4` |
| `gridstack.min.css` | GridStack | 14.1.0 | MIT | `74efc82159c5e8d28cb2cebd9f912be9d728bb07fa83896a6b62f4a843207126` |
| `world-110m.json` | [world-atlas](https://github.com/topojson/world-atlas) `countries-110m.json`, from [Natural Earth](https://www.naturalearthdata.com) | 2.0.2 | ISC (`LICENSE-world-atlas`); the Natural Earth data is in the public domain | `f79921b7a373cb442fc87dad6e3107b06b452c36d2e88178e04aefb88388808c` |

Fetched from `https://cdn.jsdelivr.net/npm/<package>@<version>/dist/<file>`
(the npm release, unmodified). `world-110m.json` is the one exception:
world-atlas's `countries-110m.json` (TopoJSON, sha256
`2516c915867c7baf18ddec727aec46c315541a07cfb3d79a6559b05d5e94eee8`)
turned into a GeoJSON FeatureCollection for ECharts' map, each country
with its Natural Earth `name` and ISO 3166 numeric `id`, coordinates
rounded to two decimals; nothing else changed. To upgrade, replace the file, update the
version and checksum here, and check the Dashboards page under the
content security policy: `script-src 'self'` and `style-src 'self'`
forbid inline scripts and `<style>` injection, which both libraries
avoid (GridStack 11 and later positions items with CSS variables).
