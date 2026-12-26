# Technical references

- **SQLite. Transaction.** Transaction execution modes. The prototype uses transactions to consistently record task state changes together with audit events. [SQLite documentation](https://www.sqlite.org/lang_transaction.html)
- **Bubblewrap.** Process isolation using Linux namespaces. The Stratum agent determines the set of resources available to the first module at startup. [Bubblewrap documentation](https://github.com/containers/bubblewrap)
- **systemd.exec(5).** Service environment, system users and directory configuration. These settings are used in server and agent services. [systemd manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- **PostgreSQL. Transactions.** Fundamentals of transactions in the server database. PostgreSQL support is now implemented in Stratum; see [current status (Russian)](/guide/status). [PostgreSQL documentation](https://www.postgresql.org/docs/current/tutorial-transactions.html)
