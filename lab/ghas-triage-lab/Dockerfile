# Imagen del laboratorio con malas prácticas A PROPÓSITO (corre como root, sin HEALTHCHECK, ADD remoto).
FROM python:3.9
ADD https://example.com/config.tar.gz /tmp/
COPY . /app
WORKDIR /app
RUN pip install -r requirements.txt
EXPOSE 5000
CMD ["python", "-m", "flask", "--app", "app.servicio", "run", "--host", "0.0.0.0"]
