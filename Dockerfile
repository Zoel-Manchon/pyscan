# pyscan — containerised so `docker run pyscan scan ...` needs zero Python setup.
FROM python:3.15-slim

WORKDIR /app
# LICENSE is not optional here: pyproject declares it, so the build
# backend reads it while generating metadata.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# The TUI extra is included so `sniff --tui` and `monitor --tui` work out of the box,
# and the sensor extra so the image can run `pyscan sensor` beside a SPAN port.
RUN pip install --no-cache-dir ".[tui,sensor]"

# pyscan is a CLI: the image IS the command.
ENTRYPOINT ["pyscan"]
CMD ["--help"]
