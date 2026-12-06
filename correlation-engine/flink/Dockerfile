FROM flink:2.2.1-scala_2.12-java17@sha256:f0aa6be1ea6979e0c0c29d02bb1a41eee0bc1a350b86a39056351db165f9f3ff

USER root
RUN groupmod --gid 10001 flink \
    && usermod --uid 10001 --gid 10001 flink \
    && mkdir -p /opt/flink/usrlib /opt/flink/log /opt/flink/run /opt/flink/.cache \
    && chown 10001:10001 /opt/flink \
    && chown -R 10001:10001 /opt/flink/conf /opt/flink/usrlib /opt/flink/log \
        /opt/flink/run /opt/flink/.cache /opt/flink/plugins
ENV HOME=/opt/flink FLINK_PID_DIR=/opt/flink/run
COPY --chown=10001:10001 target/straightjacket-detector-0.1.0.jar /opt/flink/usrlib/straightjacket-detector-0.1.0.jar
USER 10001:10001
