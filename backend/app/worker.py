"""celery -A app.worker worker --beat"""
from .jobs import celery

app = celery()
