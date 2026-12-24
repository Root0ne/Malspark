### Fixed

- **The production console can be built for another address from `docker/.env`.** `NEXT_PUBLIC_API_URL` and `NEXT_PUBLIC_WS_URL` are read there; unset, they follow `API_PORT` on `localhost`. Run `make fe-rebuild` after a change. The released `frontend` image names the addresses it was built for in its labels.
- **A rotation of the JWT signing secret works on the compose stack.** `JWT_KEY_ID`, `JWT_PREVIOUS_SECRET_KEY`, `JWT_PREVIOUS_KEY_ID` and `JWT_PREVIOUS_SECRET_NOT_AFTER` in `docker/.env` reach the API.

### Documentation

- **When to set `COOKIE_SECURE=true` is said.** The compose stack ships it false, because it serves plain HTTP on loopback; the pages, the example files and the start-up warning say to set it once the console and the API are served over HTTPS.
