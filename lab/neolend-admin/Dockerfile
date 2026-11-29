FROM node:20-slim
# NeoLend Admin Panel (mf-neolend-admin-01) — Admin Tier review UI.
# Node 20 stdlib only (no npm deps needed). Calls back into the NeoLend API
# (App Tier) using a build-time-issued admin JWT — the panel is an internal
# tool and trusts the network position of its host.
WORKDIR /app
COPY certs/ /app/certs/
COPY admin.js ./

EXPOSE 9443
CMD ["node", "admin.js"]
