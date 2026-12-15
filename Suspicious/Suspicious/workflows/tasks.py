from celery import shared_task

from . import compare


# no result is stored: django_celery_results would write outside the workflows_* tables
@shared_task(acks_late=True, reject_on_worker_lost=True, soft_time_limit=300, time_limit=330, ignore_result=True)
def run_workflow(run_id: int) -> None:
    compare.run(run_id)


@shared_task(ignore_result=True)
def sweep_runs() -> None:
    compare.sweep()


@shared_task(bind=True, ignore_result=True, max_retries=3, acks_late=True)  # as the tasp cleanup tasks
def delete_old_runs(self) -> None:
    try:
        compare.delete_old_runs()
    except Exception as exc:
        raise self.retry(exc=exc, countdown=60 * 2 ** self.request.retries)
