# Next.js production image
FROM node:20-alpine

WORKDIR /app

# Pin pnpm to the repo's packageManager version
RUN npm install -g pnpm@11.25.0

# Cache layer: install deps before copying source so a source-only change
# does not re-resolve and reinstall the entire dependency tree.
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

# Copy source and build
COPY . .
RUN pnpm build

ENV NODE_ENV=production
ENV PORT=3000
EXPOSE 3000

CMD ["pnpm", "start"]
