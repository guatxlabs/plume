// =====================================================================================
// `P10.34-t` — LES DEUX CONDENSÉS D'UNE LIGNE `cold_seal` TRAVERSENT UNE SAUVEGARDE CHIFFRÉE DE LA BASE CHAUDE ET SA
// RESTAURATION.
//
// La ligne qui scelle un jour-file porte le condensé du fichier publié (`condense`) et celui du contenu dont la copie est
// établie à la destination (`escrow_condense`). Après une reprise sur sinistre, c'est l'archive chaude restaurée qui
// les rend : les deux voies de lecture (celle des lecteurs, celle du plan d'escrow) les relisent tels qu'écrits, pour
// une table créée neuve comme pour une table d'avant le condensé étendue par la création paresseuse.
//
// Ce témoin écrit une archive : il vit ici, là où le garde-fou de posture de sauvegarde attend les témoins, et lit
// `cold_store` par `cold_store::acces_du_temoin_de_reprise` (test seulement).
// =====================================================================================

#[cfg(feature = "cold_tier")]
mod condenses_froids_traversent_la_sauvegarde {
    use super::*;
    use crate::cold_store::acces_du_temoin_de_reprise::{
        condenses_du_jour, condenses_du_plan, creer_ou_etendre_la_table_des_sceaux, TABLE_D_AVANT_LE_CONDENSE,
    };

    #[test]
    fn cx_les_condenses_traversent_la_sauvegarde_et_la_restauration() {
        const CLE: &str = "cx-cle-de-base-du-temoin";
        let _env = VERROU_ENV_PROCESSUS.read();
        for (cas, d_avant) in [("table neuve", false), ("table d'avant étendue", true)] {
            let tmp = crate::tmp_possede::TmpPossede::neuf(if d_avant { "cx-reprise-table-d-avant" } else { "cx-reprise-table-neuve" });
            let root = tmp.racine().chemin().to_path_buf();
            let src = root.join("src.db").to_string_lossy().into_owned();
            let d: [u8; 32] = [7u8; 32];
            let e: [u8; 32] = [9u8; 32];
            {
                let c = crate::db_open::open_db_keyed(&src, Some(CLE)).unwrap();
                if d_avant {
                    c.execute_batch(TABLE_D_AVANT_LE_CONDENSE).unwrap();
                }
                creer_ou_etendre_la_table_des_sceaux(&c);
                c.execute(
                    "INSERT INTO cold_seal(env_id,day,seq,expected_rows,sealed_ts,purged,max_id,ts_min,ts_max,lo_ts,lo_id,hi_id,last_file,dim_stats,condense,escrow_condense) \
                     VALUES('prod',100,0,3,1,0,3,1,2,1,1,3,1,NULL,?1,?2)",
                    rusqlite::params![d.as_slice(), e.as_slice()],
                )
                .unwrap_or_else(|x| panic!("{cas} : ligne avec les deux condensés : {x}"));
            }
            let archive = root.join("a.age").to_string_lossy().into_owned();
            crate::backup::backup_compressed(&src, &archive, Some(CLE), None).unwrap_or_else(|x| panic!("{cas} : sauvegarde {x}"));
            let dest = root.join("plume.db").to_string_lossy().into_owned();
            crate::backup::restore_compressed(&archive, &dest, Some(CLE), false, None).unwrap_or_else(|x| panic!("{cas} : restauration {x}"));
            let c = crate::db_open::open_db_keyed_without_schema_contract(&dest, Some(CLE)).unwrap();
            assert_eq!(condenses_du_jour(&c, "prod", 100), Ok(vec![Some(d)]), "{cas} : le condensé du sceau survit à la restauration");
            assert_eq!(condenses_du_plan(&c), Ok((vec![(Some(d), Some(e))], 0)), "{cas} : les deux condensés, lus par le plan");
        }
    }
}
