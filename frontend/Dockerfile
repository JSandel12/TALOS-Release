# Stage 1: Build the React Application
FROM node:20-alpine AS build

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build

# Stage 2: Serve with lightweight Nginx
FROM nginx:alpine

COPY --from=build /app/dist /usr/share/nginx/html

# Custom Nginx configuration for SPA routing, healthz, & WebSocket reverse proxying
RUN echo 'server {' \
    '    listen 3000;' \
    '    server_name _;' \
    '    location / {' \
    '        root /usr/share/nginx/html;' \
    '        index index.html index.htm;' \
    '        try_files $uri $uri/ /index.html;' \
    '    }' \
    '    location = /healthz {' \
    '        proxy_pass http://proxy-gateway:8080/healthz;' \
    '        proxy_set_header Host $host;' \
    '    }' \
    '    location = /metrics {' \
    '        proxy_pass http://proxy-gateway:8080/metrics;' \
    '        proxy_set_header Host $host;' \
    '    }' \
    '    location /api/ {' \
    '        proxy_pass http://proxy-gateway:8080/api/;' \
    '        proxy_set_header Host $host;' \
    '        proxy_set_header X-Real-IP $remote_addr;' \
    '    }' \
    '    location /v1/ {' \
    '        proxy_pass http://proxy-gateway:8080/v1/;' \
    '        proxy_set_header Host $host;' \
    '        proxy_set_header X-Real-IP $remote_addr;' \
    '    }' \
    '    location /ws/ {' \
    '        proxy_pass http://proxy-gateway:8080/ws/;' \
    '        proxy_http_version 1.1;' \
    '        proxy_set_header Upgrade $http_upgrade;' \
    '        proxy_set_header Connection "Upgrade";' \
    '        proxy_set_header Host $host;' \
    '    }' \
    '}' > /etc/nginx/conf.d/default.conf

EXPOSE 3000

CMD ["nginx", "-g", "daemon off;"]
