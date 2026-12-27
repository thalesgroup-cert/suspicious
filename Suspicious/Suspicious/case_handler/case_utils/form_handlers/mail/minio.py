import logging
from pathlib import Path
from typing import Optional, Dict

from common.storage import FREE_FORM_BUCKET_TAGS, ObjectStore, StoreError, get_store

logger = logging.getLogger(__name__)

TAG_STATUS_TODO = "To Do"
TAG_KEY_STATUS = "Status"


class MinioManager:
    """
    A utility class to manage MinIO interactions: client initialization,
    bucket lifecycle and file uploads.
    """

    def __init__(self):
        """
        Initialize the MinIO client from the shared ``storage.s3`` runtime config.
        """
        self.client = self._default_client()

    def _default_client(self) -> Optional[ObjectStore]:
        """
        Create and return a MinIO client from the shared ``storage.s3`` config.

        Returns:
            ObjectStore | None: Initialized client or None on failure.
        """
        try:
            client = get_store()
            logger.info("Object store initialized via get_store()")
            return client
        except Exception as e:
            logger.critical("Failed to initialize MinIO client: %s", e, exc_info=True)
            return None

    def bucket_exists(self, bucket_name: str) -> bool:
        """
        Check if a bucket exists in MinIO.

        Args:
            bucket_name (str): Name of the bucket to check.

        Returns:
            bool: True if bucket exists, False otherwise.
        """
        if not self.client:
            return False
        try:
            exists = self.client.bucket_exists(bucket_name)
            logger.debug("Bucket '%s' exists? %s", bucket_name, exists)
            return exists
        except StoreError as e:
            logger.error("Error checking bucket existence '%s': %s", bucket_name, e)
            return False

    def ensure_bucket(self, bucket_name: str, tags: Optional[Dict[str, str]] = None) -> bool:
        """
        Ensure bucket exists, create it if necessary, and optionally apply tags.

        Args:
            bucket_name (str): Target bucket name.
            tags (Dict[str, str], optional): Tags to set on creation.

        Returns:
            bool: True if bucket exists or was created; False on error.
        """
        if not self.client:
            logger.error("MinIO client unavailable.")
            return False

        try:
            if not self.bucket_exists(bucket_name):
                self.client.ensure_bucket(bucket_name)
                logger.info("Created bucket '%s'", bucket_name)
                if tags and FREE_FORM_BUCKET_TAGS in self.client.capabilities:
                    self.client.set_bucket_labels(bucket_name, tags)
                    logger.info("Applied tags to bucket '%s': %s", bucket_name, tags)
                elif tags:
                    logger.debug("Store lacks free-form bucket tags; not labelling '%s'", bucket_name)
            return True
        except StoreError as e:
            logger.error("Store error during ensure_bucket('%s'): %s", bucket_name, e)
        except Exception as e:
            logger.error("Unexpected error during ensure_bucket('%s'): %s", bucket_name, e, exc_info=True)
        return False

    def upload_file(self, bucket_name: str, file_path: Path, object_name: str, tags: Optional[Dict[str, str]] = None):
        """
        Upload a single file to a specified bucket with optional tags.

        Args:
            bucket_name (str): Target bucket name.
            file_path (Path): Local file path to upload.
            object_name (str): Destination path/name in bucket.
            tags (Dict[str, str], optional): Tags to set on the object.
        """
        if not self.client:
            logger.error("MinIO client unavailable for upload.")
            return
        try:
            with file_path.open('rb') as data:
                size = file_path.stat().st_size
                self.client.put(
                    bucket_name,
                    object_name,
                    data,
                    length=size,
                    content_type="application/octet-stream",
                    tags=tags or None,
                )
                logger.info("Uploaded '%s' to '%s/%s' (tags: %s)", file_path, bucket_name, object_name, tags or {})
        except StoreError as e:
            logger.error("Store error uploading '%s': %s", file_path, e)
        except Exception as e:
            logger.error("Error uploading '%s': %s", file_path, e, exc_info=True)

    def upload_directory(self, source_dir: Path, bucket_name: str, base_object_path: str = "", default_tags: Optional[Dict[str, str]] = None, tag_bucket: bool = True):
        """
        Upload all files in a directory to a MinIO bucket, preserving structure.

        Args:
            source_dir (Path): Local directory to upload.
            bucket_name (str): Target bucket name.
            base_object_path (str): Base prefix in bucket for objects.
            default_tags (Dict[str, str], optional): Tags to apply to each file.
            tag_bucket (bool): Tag a newly created bucket Status=To Do, which the
                legacy scanner reads as "this whole bucket is one submission".
                Pass False for a shared bucket holding many submissions.
        """
        if not source_dir.is_dir():
            logger.error("Source '%s' is not a valid directory.", source_dir)
            return

        ensure_tags = {TAG_KEY_STATUS: TAG_STATUS_TODO} if tag_bucket else None
        if not self.ensure_bucket(bucket_name, tags=ensure_tags):
            logger.error("Cannot upload: bucket '%s' ensure failed.", bucket_name)
            return

        for file_path in source_dir.rglob('*'):
            if file_path.is_file():
                rel = str(file_path.relative_to(source_dir)).replace("\\", "/")
                obj_name = f"{base_object_path.rstrip('/')}/{rel}" if base_object_path else rel
                self.upload_file(bucket_name, file_path, obj_name, default_tags)
