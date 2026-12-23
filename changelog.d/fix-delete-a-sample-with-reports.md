### Fixed

- **A sample with stored reports can be deleted.** `DELETE /api/v1/samples/{id}`
  deletes each report first and writes its deletion on the audit chain, as
  deleting a report does, then the jobs and the sample, in one transaction. When
  a deletion cannot be recorded, nothing is deleted and the answer is 503.
