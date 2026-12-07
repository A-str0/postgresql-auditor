FROM postgres:18.3-trixie
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        postgresql-18=18.7-1.pgdg13+5 postgresql-18-jit=18.7-1.pgdg13+5 postgresql-18-pgaudit=18.1-1.pgdg13+1 \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0750 -o postgres -g postgres /var/log/postgresql/audit
COPY init.sql /docker-entrypoint-initdb.d/10-demo.sql
