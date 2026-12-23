### Fixed

- **A large report no longer stalls the API.** Markdown, HTML, PDF, bundle, MISP
  and IOC exports are made in threads of their own, two at a time; a third waits
  its turn while every other request goes on being answered, and is dropped if its
  client leaves. The report page is prepared off the event loop too. The files are
  the same.
