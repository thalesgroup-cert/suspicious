

def set_preprocessing(rows, version):
    """Test set-up only: put a ledger queryset on an old preprocessing version, past the append-only guard."""
    from django.db.models import QuerySet
    QuerySet.update(rows, preprocessing_version=version)
