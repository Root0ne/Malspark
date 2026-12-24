### Changed

- **unblob 26.11.26 opens more containers.** `container_extract` unpacks RPM packages, LVM2 volumes, LZFSE streams, TP-Link MiniFS, NuttX CROMFS and Qualcomm Atheros LZMA images, and takes a universal Mach-O binary apart into one file per architecture. The row of an encrypted ZIP or RAR archive, which is not unpacked, gives the reason in `not_extracted`.
