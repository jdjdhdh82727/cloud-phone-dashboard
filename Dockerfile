FROM node:22-alpine

WORKDIR /app

# Install wget, download server.js, and install express
RUN apk add --no-cache wget \
  && wget -O server.js https://raw.githubusercontent.com/jdjdhdh82727/cloud-phone-dashboard/refs/heads/main/server.js \
  && npm install express

EXPOSE 3000

CMD ["node", "server.js"]
