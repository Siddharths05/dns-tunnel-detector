FROM python:3.11-slim
RUN apt-get update && apt-get install -y libpcap-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN python data/generate_samples.py && python detection/ml_model.py
CMD ["python", "api/app.py"]