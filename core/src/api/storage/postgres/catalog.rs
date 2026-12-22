use super::*;
use crate::api::catalog::{normalize, PackageCatalog};
use tokio_postgres::GenericClient;

#[derive(Debug)]
pub(in crate::api) enum CatalogError {
    Database(Error),
    Invalid(&'static str),
    Forbidden,
    Missing,
}

impl From<Error> for CatalogError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

async fn require_group(db: &impl GenericClient, group: &str) -> Result<(), CatalogError> {
    if db
        .query_opt("SELECT id FROM groups WHERE id=$1", &[&group])
        .await?
        .is_none()
    {
        return Err(CatalogError::Missing);
    }
    Ok(())
}

pub(super) async fn read_names(db: &impl GenericClient, group: &str) -> Result<Vec<String>, Error> {
    db.query(
        "SELECT name FROM group_packages WHERE group_id=$1 ORDER BY name",
        &[&group],
    )
    .await?
    .into_iter()
    .map(|r| r.try_get(0))
    .collect()
}

// HTTP authorization is shared with the existing SQLite catalog routes.
pub(in crate::api) async fn list_catalog(
    db: &Client,
    group: &str,
) -> Result<PackageCatalog, CatalogError> {
    require_group(db, group).await?;
    Ok(PackageCatalog {
        packages: read_names(db, group).await?,
    })
}

pub(in crate::api) async fn replace_catalog(
    db: &mut Client,
    actor: DispatchActor<'_>,
    group: &str,
    mut catalog: PackageCatalog,
) -> Result<PackageCatalog, CatalogError> {
    normalize(&mut catalog).map_err(CatalogError::Invalid)?;
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let audit_actor = actor
        .authorize(&tx, group)
        .await?
        .ok_or(CatalogError::Forbidden)?;
    require_group(&tx, group).await?;
    if read_names(&tx, group).await? != catalog.packages {
        tx.execute("DELETE FROM group_packages WHERE group_id=$1", &[&group])
            .await?;
        tx.execute(
            "INSERT INTO group_packages(group_id,name) SELECT $1,name FROM unnest($2::text[]) AS packages(name)",
            &[&group,&catalog.packages],
        ).await?;
        tx.execute(
            "INSERT INTO events(group_id,actor,event,object) VALUES($1,$2,'packages.changed',$1)",
            &[&group, &audit_actor],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(catalog)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::dispatch::DispatchError;
    use super::*;
    use crate::api::storage::{DispatchInput, DispatchRequest};
    use crate::api::GroupQuery;
    const GROUP: &str = "catalog-test";
    fn catalog(packages: &[&str]) -> PackageCatalog {
        PackageCatalog {
            packages: packages.iter().map(|x| x.to_string()).collect(),
        }
    }

    pub(in crate::api) async fn verify(db: &mut Client) {
        db.batch_execute(
            "INSERT INTO groups VALUES ('catalog-test');
             INSERT INTO devices(id,group_id) VALUES ('catalog-pc','catalog-test');
             INSERT INTO identities VALUES(decode('21','hex'),'catalog-op','operator','catalog-test'),
                (decode('22','hex'),'catalog-view','viewer','catalog-test');"
        ).await.unwrap();
        let op = || DispatchActor::Operator {
            id: "catalog-op",
            digest: &[0x21],
        };
        assert!(matches!(
            list_catalog(db, "no-such-group").await,
            Err(CatalogError::Missing)
        ));
        assert!(list_catalog(db, GROUP).await.unwrap().packages.is_empty());
        assert!(matches!(
            replace_catalog(db, op(), GROUP, catalog(&["bash", "bash"])).await,
            Err(CatalogError::Invalid("duplicate package name"))
        ));
        assert!(matches!(
            replace_catalog(db, op(), GROUP, catalog(&["invalid package"])).await,
            Err(CatalogError::Invalid(
                "expected up to 8 valid package names"
            ))
        ));
        assert!(matches!(
            replace_catalog(
                db,
                DispatchActor::Operator {
                    id: "catalog-view",
                    digest: &[0x22]
                },
                GROUP,
                catalog(&["bash"])
            )
            .await,
            Err(CatalogError::Forbidden)
        ));
        assert!(matches!(
            replace_catalog(db, op(), "A-other", catalog(&["bash"])).await,
            Err(CatalogError::Forbidden)
        ));
        for list in [&["coreutils", "bash"][..], &["bash", "coreutils"][..]] {
            assert_eq!(
                replace_catalog(db, op(), GROUP, catalog(list))
                    .await
                    .unwrap()
                    .packages,
                ["bash", "coreutils"]
            );
        }
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT catalog_rollback CHECK (event <> 'packages.changed') NOT VALID").await.unwrap();
        assert!(matches!(
            replace_catalog(db, op(), GROUP, catalog(&["sed"])).await,
            Err(CatalogError::Database(_))
        ));
        assert_eq!(
            list_catalog(db, GROUP).await.unwrap().packages,
            ["bash", "coreutils"]
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT catalog_rollback")
            .await
            .unwrap();

        let dispatch_req = |action| {
            DispatchRequest::new(DispatchInput {
                group: GROUP.into(),
                action,
                expected_devices: Some(vec!["catalog-pc".into()]),
            })
            .ok()
            .unwrap()
        };
        // Install policy is verified only as an inert queued record. No agent or
        // package manager is invoked in this fixture.
        let stale = dispatch_req(Action::PackageListInstall {
            packages: vec!["bash".into()],
        });
        assert!(matches!(
            dispatch(db, op(), "install", &stale).await,
            Err(DispatchError::Conflict(
                "group package list changed; refresh it before assigning"
            ))
        ));
        for (key, action) in [
            ("inventory", Action::Inventory {}),
            ("os", Action::OsRelease {}),
            (
                "label",
                Action::DeviceLabel {
                    label: "fixture".into(),
                },
            ),
            (
                "install",
                Action::PackageListInstall {
                    packages: vec!["bash".into(), "coreutils".into()],
                },
            ),
        ] {
            let request = dispatch_req(action.clone());
            let (created, batch) = dispatch(db, op(), key, &request).await.unwrap();
            assert!(created);
            assert_eq!(batch.task_ids.len(), 1);
            let task_id = batch.task_ids[0];
            let row=db.query_one("SELECT b.action,t.status,t.attempt FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=$1",&[&task_id]).await.unwrap();
            assert_eq!(serde_json::from_str::<Action>(row.get(0)).unwrap(), action);
            assert_eq!((row.get::<_, &str>(1), row.get::<_, i64>(2)), ("queued", 0));
            assert_eq!(
                dispatch(db, op(), key, &request).await.unwrap(),
                (false, batch)
            );
        }
        assert!(replace_catalog(db, op(), GROUP, catalog(&[]))
            .await
            .unwrap()
            .packages
            .is_empty());
        assert!(list_catalog(db, GROUP).await.unwrap().packages.is_empty());
        let audit = list_events(
            db,
            GroupQuery {
                group: GROUP.into(),
                after: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|row| row.event == "packages.changed")
                .count(),
            2
        );
        assert!(audit.iter().all(|row| row.actor == "operator/catalog-op"));
        println!("PASS: PG18 catalog validation, scope, no-op, audit rollback, and remaining typed dispatch variants (queued only)");
    }
}
