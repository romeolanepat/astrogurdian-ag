# Third-party data and code

## Three.js r160 — MIT
`three.min.js`, licence in `THREE_LICENSE.txt`. Inlined into the page at build
time so the deliverable loads nothing over the network.

## Coastlines — Natural Earth, public domain
Taken from [world-atlas](https://github.com/topojson/world-atlas) by Michael
Bostock (ISC, see `WORLD_ATLAS_LICENSE.txt`), which packages
[Natural Earth](https://www.naturalearthdata.com/) vector data. Natural Earth is
in the public domain.

`countries-50m` and `land-50m` are decoded from TopoJSON, simplified with
Ramer-Douglas-Peucker at a 0.06 degree tolerance, quantised to 0.05 degrees and
packed as zig-zag varints by `src/geodata-extract.js`. The result is
`src/geodata.js` — 408 land rings and India's outline, about 34 KB.

## Night lights — GeoNames, CC BY 4.0
Settlement coordinates from [cities.json](https://github.com/lutangar/cities.json)
(CC BY 4.0, see `CITIES_JSON_LICENSE.txt`), which packages the
[GeoNames](https://www.geonames.org/) gazetteer (also CC BY 4.0).

172,220 settlements are binned into a 1-degree grid and stored as a run-length
encoded density map, about 14 KB. The lights on the globe's night side are that
density, not an artist's impression. **CC BY 4.0 requires attribution**, which is
given here, in the README, and in the page's own "How it works" panel.

## Not from anywhere
Terrain colouring, cloud cover, ocean shading and the atmosphere are stylised.
They are not measured data and are not presented as such.

## Reproducing geodata.js
```bash
npm pack world-atlas cities.json     # then extract both tarballs
node src/geodata-extract.js          # writes geodata.js
```
