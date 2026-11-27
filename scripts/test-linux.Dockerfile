FROM node:24-bookworm AS base
COPY engine.test /usr/local/bin/engine.test

FROM base AS build-step
ARG CACHE_BUST=0
ARG PIN_TEST_NETWORK=
ENV PIN_TEST_NETWORK=$PIN_TEST_NETWORK
USER 1000:1000
RUN engine.test -test.v
