# release.yml's `build` container for `cargo xtask act`: the manylinux image of the leg (BASE)
# with the runner image's (RUNNER) Node added, which needs glibc 2.28. GitHub's runner brings its
# own Node into a job container; act runs the JavaScript actions with the container's.
ARG BASE
ARG RUNNER
FROM ${RUNNER} AS runner
FROM ${BASE}
COPY --from=runner /usr/local/bin/node /usr/local/bin/node
