FROM eclipse-temurin:17-jre-alpine

WORKDIR /app

RUN apk add --no-cache wget tzdata git openssh-client ca-certificates subversion nodejs \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && echo Asia/Shanghai > /etc/timezone

COPY backend/vuln-platform.jar /app/app.jar
COPY frontend /app/frontend

ENV SPRING_PROFILES_ACTIVE=test \
    TZ=Asia/Shanghai \
    VULN_UI_STATIC_DIR=/app/frontend \
    VULN_UI_URL=http://127.0.0.1:8080 \
    VULN_STORAGE_DIR=/app/data/uploads \
    JAVA_TOOL_OPTIONS="-Dfile.encoding=UTF-8 -Duser.timezone=Asia/Shanghai"

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --retries=12 \
    CMD wget -qO- http://127.0.0.1:8080/actuator/health || exit 1

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
