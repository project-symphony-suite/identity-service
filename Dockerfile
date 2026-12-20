FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/identity-service ./cmd/identity-service

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/identity-service /identity-service
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/identity-service"]
