# ML-IDPS live dashboard

React interface for the real-time IDS/IPS: live counters, connections per second by class,
alert history and blocked IPs (with an Unblock button). It reads the JSON API that the IDS
serves itself (`ids/api.py`, started with `live_ids --api`).

```
npm install
npm run build                 # -> dist/, then copy dist/ to the victim (react_frontend/dist)
npm run dev                   # development on Windows: /api is proxied to http://192.168.138.20:8000
                              # (another IDS: set IDS_URL=http://host:port)
```
