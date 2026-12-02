//! Account capacity for hosted Recovery Kits, counted per Cube and network.

use crate::chain::{ChainId, ChainIdExt};
use crate::services::coincube::{CoincubeClient, ConnectPlan, CubeResponse, PlanStatus, PlanTier};
use coincube_ui::localized_format;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KitSlot {
    Allowed,
    Refused {
        limit: u32,
        used: u32,
    },
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CubeRef<'a> {
    pub id: Option<u64>,
    pub uuid: &'a str,
    pub network: &'a str,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct KitCapacity {
    pub slot: KitSlot,
    pub plan: &'static str,
    pub network: &'static str,
}

pub(crate) fn hosted_kit_slot(
    limit: Option<u32>,
    cubes: Option<&[CubeResponse]>,
    cube: CubeRef<'_>,
) -> KitSlot {
    let Some(cubes) = cubes else {
        return KitSlot::Unknown;
    };
    if cubes.iter().any(|listed| {
        listed.network == cube.network
            && listed.has_recovery_kit
            && match cube.id {
                Some(id) => listed.id == id,
                None => listed.uuid == cube.uuid,
            }
    }) {
        return KitSlot::Allowed;
    }
    let Some(limit) = limit else {
        return KitSlot::Unknown;
    };
    let used = cubes.iter()
        .filter(|listed| listed.network == cube.network && listed.has_recovery_kit)
        .fold(0_u32, |used, _| used.saturating_add(1));
    if used < limit {
        KitSlot::Allowed
    } else {
        KitSlot::Refused { limit, used }
    }
}

impl KitSlot {
    pub(crate) fn refusal_copy(
        self,
        plan: &str,
        network: &str,
        settings: bool,
    ) -> Option<String> {
        let Self::Refused { limit, .. } = self else { return None; };
        let allowance = match limit {
            0 => localized_format!("{} includes no hosted Recovery Kits.", "{} no incluye kits de recuperación alojados.", plan),
            1 => localized_format!("{} includes 1 hosted Recovery Kit on {}, and it is in use.", "{} incluye 1 kit de recuperación alojado en {}, y está en uso.", plan, network),
            _ => localized_format!("{} includes {} hosted Recovery Kits on {}, and all {} are in use.", "{} incluye {} kits de recuperación alojados en {}, y los {} están en uso.", plan, limit, network, limit),
        };
        let backup = if settings {
            localized_format!("Back up this Cube with the seed phrase above.", "Haz una copia de este Cube con la frase semilla de arriba.")
        } else {
            localized_format!("Back up this Cube with its seed phrase.", "Haz una copia de este Cube con su frase semilla.")
        };
        Some(format!("{allowance} {backup}"))
    }

    pub(crate) fn is_allowed(self) -> bool {
        self == Self::Allowed
    }

    pub(crate) fn status_word(self) -> String {
        match self {
            Self::Refused { limit: 0, .. } => localized_format!("Not included", "No incluido"),
            Self::Refused { limit, .. } => localized_format!("All {} in use", "Los {} en uso", limit),
            Self::Unknown => localized_format!("Plan not checked", "Plan sin comprobar"),
            Self::Allowed => localized_format!("Available", "Disponible"),
        }
    }
}

/// Use the account's current entitlement; an expired paid plan is Free.
pub(crate) fn plan_details(plan: Option<&ConnectPlan>) -> (Option<u32>, &'static str) {
    let Some(plan) = plan else { return (None, ""); };
    if matches!(plan.status, PlanStatus::PastDue) && plan.grace_until(chrono::Utc::now()).is_none() {
        return (Some(0), "Free");
    }
    let name = match plan.plan {
        PlanTier::Free => "Free",
        PlanTier::Pro => "Pro",
        PlanTier::Estate => "Estate",
    };
    (Some(plan.entitlements.recovery_kit_limit), name)
}

impl KitCapacity {
    pub(crate) fn for_cube(plan: Option<&ConnectPlan>, cubes: Option<&[CubeResponse]>, cube: CubeRef<'_>) -> Self {
        let (limit, plan) = plan_details(plan);
        let network = match ChainId::from_api_str(cube.network) {
            Some(ChainId::Bitcoin) => "Bitcoin mainnet",
            Some(chain) => chain.label(),
            None => "this network",
        };
        Self { slot: hosted_kit_slot(limit, cubes, cube), plan, network }
    }
}

/// Refresh the plan and the entire account list before settings offers a new kit.
pub(crate) async fn fetch_capacity(client: CoincubeClient, cube_id: u64) -> Result<KitCapacity, String> {
    let (plan, cubes) = tokio::try_join!(client.get_connect_plan(), client.list_cubes())
        .map_err(|error| error.to_string())?;
    let cube = cubes.iter().find(|cube| cube.id == cube_id)
        .ok_or_else(|| "Connect no longer lists this Cube.".to_string())?;
    Ok(KitCapacity::for_cube(Some(&plan), Some(&cubes), CubeRef {
        id: Some(cube_id), uuid: &cube.uuid, network: &cube.network,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::coincube::CubeResponse;

    fn cube(id: u64, network: &str, has_kit: bool) -> CubeResponse {
        serde_json::from_value(serde_json::json!({
            "id": id, "uuid": format!("cube-{id}"), "name": "Cube",
            "network": network, "status": "active", "hasRecoveryKit": has_kit
        }))
        .unwrap()
    }

    #[test]
    fn capacity_counts_only_hosted_cubes_on_the_same_network() {
        let target = CubeRef {
            id: None,
            uuid: "new",
            network: "mainnet",
        };
        let cubes = vec![
            cube(1, "mainnet", true),
            cube(2, "mainnet", true),
            cube(3, "mainnet", false),
            cube(4, "testnet4", true),
        ];
        assert_eq!(
            hosted_kit_slot(Some(0), Some(&cubes), target),
            KitSlot::Refused { limit: 0, used: 2 }
        );
        assert_eq!(
            hosted_kit_slot(Some(3), Some(&cubes), target),
            KitSlot::Allowed
        );
        let mut full = cubes;
        full.push(cube(5, "mainnet", true));
        assert_eq!(
            hosted_kit_slot(Some(3), Some(&full), target),
            KitSlot::Refused { limit: 3, used: 3 }
        );
        assert_eq!(
            hosted_kit_slot(
                Some(3),
                Some(&full),
                CubeRef {
                    network: "signet",
                    ..target
                }
            ),
            KitSlot::Allowed
        );
    }

    #[test]
    fn existing_kits_can_be_updated_at_capacity_and_on_free() {
        let cubes = vec![
            cube(1, "mainnet", true),
            cube(2, "mainnet", true),
            cube(3, "mainnet", true),
        ];
        for limit in [Some(0), Some(3), None] {
            for target in [
                CubeRef {
                    id: Some(1),
                    uuid: "not-used",
                    network: "mainnet",
                },
                CubeRef {
                    id: None,
                    uuid: "cube-1",
                    network: "mainnet",
                },
            ] {
                assert_eq!(
                    hosted_kit_slot(limit, Some(&cubes), target),
                    KitSlot::Allowed
                );
            }
        }
        assert_eq!(
            hosted_kit_slot(
                Some(0),
                Some(&cubes),
                CubeRef {
                    id: Some(99),
                    uuid: "cube-1",
                    network: "mainnet"
                }
            ),
            KitSlot::Refused { limit: 0, used: 3 }
        );
    }

    #[test]
    fn missing_plan_or_cube_list_does_not_allow_a_new_kit() {
        let target = CubeRef {
            id: None,
            uuid: "new",
            network: "mainnet",
        };
        assert_eq!(hosted_kit_slot(None, Some(&[]), target), KitSlot::Unknown);
        assert_eq!(hosted_kit_slot(Some(3), None, target), KitSlot::Unknown);
    }

    #[test]
    fn refused_settings_copy_names_capacity_and_local_backup() {
        assert_eq!(KitSlot::Refused { limit: 0, used: 0 }.refusal_copy("Free", "Bitcoin mainnet", true).as_deref(),
            Some("Free includes no hosted Recovery Kits. Back up this Cube with the seed phrase above."));
        assert_eq!(KitSlot::Refused { limit: 3, used: 3 }.refusal_copy("Pro", "Bitcoin mainnet", true).as_deref(),
            Some("Pro includes 3 hosted Recovery Kits on Bitcoin mainnet, and all 3 are in use. Back up this Cube with the seed phrase above."));
        assert!(KitSlot::Allowed
            .refusal_copy("Free", "Bitcoin mainnet", true)
            .is_none());
    }
}
