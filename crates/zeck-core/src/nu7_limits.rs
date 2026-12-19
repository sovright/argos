//! ZIP 218 transaction limits, ZIP 219 Sapling rules and recovery batching.
//!
//! The consensus limits apply to blocks; a transaction must fit by itself.
//! Counts include builder padding, and transparent inputs do not consume this budget.
use nonempty::NonEmpty;
#[allow(deprecated)]
use zcash_client_backend::zip321;
use zcash_client_backend::{
    fees::{StandardFeeRule, TransactionBalance},
    proposal::{Proposal, ShieldedInputs, Step},
    wallet::{Note, ReceivedNote},
};
use zcash_keys::address::Address;
use zcash_primitives::transaction::{
    builder::BundlePadding,
    coinbase,
    components::orchard::bundle_version_for_branch,
    fees::{zip317::marginal_fee, FeeRule},
    zip248::BundleType,
    Transaction, TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    value::Zatoshis,
    PoolType,
};
use zcash_transparent::bundle::pq;

use crate::error::{ZeckError, ZeckResult};

pub const SAPLING_IO_LIMIT: usize = 300;
pub const ORCHARD_ACTION_LIMIT: usize = 330;
pub const GLOBAL_SHIELDED_LIMIT: usize = 330;

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ShieldedCounts {
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
    pub orchard: usize,
    pub ironwood: usize,
    pub joinsplits: usize,
}

impl ShieldedCounts {
    fn validate(self) -> ZeckResult<()> {
        let sapling = self.sapling_spends.checked_add(self.sapling_outputs);
        let total = sapling
            .and_then(|n| n.checked_add(self.orchard))
            .and_then(|n| n.checked_add(self.ironwood))
            .and_then(|n| {
                self.joinsplits
                    .checked_mul(2)
                    .and_then(|j| n.checked_add(j))
            });
        if sapling.is_none_or(|n| n > SAPLING_IO_LIMIT)
            || self.orchard > ORCHARD_ACTION_LIMIT
            || self.ironwood > ORCHARD_ACTION_LIMIT
            || self.joinsplits != 0
            || total.is_none_or(|n| n > GLOBAL_SHIELDED_LIMIT)
        {
            return Err(ZeckError::TransactionBuild(format!(
                "transaction exceeds the NU7 ZIP 218 shielded budget: {self:?}"
            )));
        }
        Ok(())
    }
}

fn build_error(error: impl std::fmt::Display) -> ZeckError {
    ZeckError::TransactionBuild(format!("planning bounded recovery: {error}"))
}

fn counts<P: Parameters, N>(
    params: &P,
    height: BlockHeight,
    step: &Step<N>,
) -> ZeckResult<ShieldedCounts> {
    let spends = step.input_count_in_pool(PoolType::SAPLING);
    let outputs =
        step.output_count_in_pool(PoolType::SAPLING) + step.change_count_in_pool(PoolType::SAPLING);
    let sapling = sapling_crypto::builder::BundleType::DEFAULT;
    let branch = BranchId::for_height(params, height);
    let orchard = bundle_version_for_branch(branch, orchard::ValuePool::Orchard)
        .map(|version| step.orchard_action_count(BundlePadding::DEFAULT, version))
        .transpose()
        .map_err(build_error)?
        .unwrap_or(0);
    let ironwood = bundle_version_for_branch(branch, orchard::ValuePool::Ironwood)
        .map(|version| step.ironwood_action_count(step.ironwood_bundle_padding(), version))
        .transpose()
        .map_err(build_error)?
        .unwrap_or(0);
    Ok(ShieldedCounts {
        sapling_spends: sapling.num_spends(spends).map_err(build_error)?,
        sapling_outputs: sapling.num_outputs(spends, outputs).map_err(build_error)?,
        orchard,
        ironwood,
        joinsplits: 0,
    })
}

fn has_non_sapling_inputs<N>(step: &Step<N>) -> bool {
    step.input_in_pool(PoolType::TRANSPARENT)
        || step.input_in_pool(PoolType::ORCHARD)
        || step.input_in_pool(PoolType::IRONWOOD)
        || !step.prior_step_inputs().is_empty()
}

/// The builder pads Sapling spends with outputs even on a full withdrawal.
/// Isolate them from other inputs to satisfy ZIP 219 including that padding.
fn mixes_sapling_spends<N>(proposal: &Proposal<StandardFeeRule, N>) -> bool {
    proposal
        .steps()
        .iter()
        .any(|step| step.input_in_pool(PoolType::SAPLING) && has_non_sapling_inputs(step))
}

/// ZIP 219's wallet rule applies to requested payments and change, before the
/// builder pads withdrawals with dummy outputs. The SDK only supports spending
/// transparent outputs from earlier steps. A balanced step funded solely by
/// Sapling inputs cannot increase the Sapling pool balance.
pub(crate) fn validate_zip219<P: Parameters, N>(
    params: &P,
    proposal: &Proposal<StandardFeeRule, N>,
) -> ZeckResult<()> {
    if params.is_nu_active(NetworkUpgrade::Nu8, proposal.min_target_height().into()) {
        for step in proposal.steps() {
            if (step.output_in_pool(PoolType::SAPLING) || step.change_in_pool(PoolType::SAPLING))
                && has_non_sapling_inputs(step)
            {
                return Err(build_error(
                    "NU8 ZIP 219 requires Sapling payments and change to use only Sapling inputs",
                ));
            }
        }
    }
    Ok(())
}

fn validate_zip218<P: Parameters, N>(
    params: &P,
    proposal: &Proposal<StandardFeeRule, N>,
) -> ZeckResult<()> {
    let height = BlockHeight::from(proposal.min_target_height());
    if params.is_nu_active(NetworkUpgrade::Nu7, height) {
        for step in proposal.steps() {
            counts(params, height, step)?.validate()?;
        }
    }
    Ok(())
}

/// A send-max spends only shielded notes. Its sole possible transparent
/// payment is a ZIP 273 recipient, whose 42-byte output costs two ZIP 317
/// actions. A shielded donation is accounted for by the padded bundle counts.
fn send_max_fee<P: Parameters>(
    params: &P,
    height: BlockHeight,
    rule: &StandardFeeRule,
    count: ShieldedCounts,
    pays_pq: bool,
) -> ZeckResult<Zatoshis> {
    rule.fee_required(
        params,
        height,
        [],
        pays_pq.then_some(pq::OUTPUT_BYTES),
        count.sapling_spends,
        count.sapling_outputs,
        count.orchard,
        count.ironwood,
    )
    .map_err(build_error)
}

fn check_pq_version<P: Parameters>(
    params: &P,
    height: BlockHeight,
    version: Option<TxVersion>,
) -> ZeckResult<()> {
    // NU8 still defaults to v6. A PQ proposal must explicitly select v7.
    if version != Some(TxVersion::V7)
        || !TxVersion::V7.valid_in_branch(BranchId::for_height(params, height))
    {
        return Err(build_error(
            "PQ payments require a version 7 transaction at NU8 or later",
        ));
    }
    Ok(())
}

/// A reviewed transparent payment in a wallet proposal always goes to a
/// single PQ receiver. An optional shielded donation precedes that payment.
fn planned_pq_output<P: Parameters, N>(
    params: &P,
    step: &Step<N>,
) -> ZeckResult<Option<pq::Output<Zatoshis>>> {
    if !step.output_in_pool(PoolType::TRANSPARENT) {
        return Ok(None);
    }
    let payments = step.transaction_request().payments();
    let (&recipient_index, payment) = payments
        .last_key_value()
        .ok_or_else(|| build_error("missing PQ payment"))?;
    if payments.len() > 2
        || recipient_index != payments.len() - 1
        || step.payment_pools().get(&recipient_index) != Some(&PoolType::TRANSPARENT)
        || step.output_count_in_pool(PoolType::TRANSPARENT) != 1
        || step.shielded_inputs().is_none()
        || step.input_in_pool(PoolType::TRANSPARENT)
        || !step.prior_step_inputs().is_empty()
        || step.change_in_pool(PoolType::TRANSPARENT)
        || step
            .balance()
            .proposed_change()
            .iter()
            .any(|c| c.value() != Zatoshis::ZERO)
    {
        return Err(build_error(
            "expected an independent shielded sweep to one PQ recipient",
        ));
    }
    let recipient = Address::try_from_zcash_address(params, payment.recipient_address().clone())
        .map_err(build_error)?;
    let Address::Unified(ua) = recipient else {
        return Err(build_error("a PQ payment requires a Unified Address"));
    };
    let receiver = ua
        .pq_p2sh()
        .filter(|_| ua.orchard().is_none() && ua.sapling().is_none())
        .ok_or_else(|| build_error("transparent sweep payment requires a PQ-only recipient"))?;
    crate::address::check_pq_protocol(receiver)?;
    let amount = payment
        .amount()
        .ok_or_else(|| build_error("PQ payment has no amount"))?;
    crate::address::check_pq_amount(amount.into_u64())?;
    Ok(Some(zcash_keys::keys::transparent::pq::receiver_output(
        receiver, amount,
    )))
}

/// Verify signed wallet transactions against the matching reviewed step.
/// V7 has an explicit fee, so a fee comparison alone cannot check the
/// output value, scheme or commitment. No wallet sweep pays a legacy address.
pub(crate) fn verify_wallet_payment<P: Parameters, N>(
    params: &P,
    step: &Step<N>,
    tx: &Transaction,
) -> ZeckResult<()> {
    let expected = planned_pq_output(params, step)?;
    let bundle = tx.transparent_bundle();
    if bundle.is_some_and(|b| !b.vout().is_empty() || !b.pq_inputs().is_empty())
        || bundle.map_or(&[][..], |b| b.pq_outputs()) != expected.as_slice()
    {
        return Err(build_error(
            "signed transparent outputs differ from the reviewed payment",
        ));
    }
    if expected.is_some() {
        let fee = tx
            .fee_paid::<zcash_protocol::value::BalanceError, _>(|_| Ok(None))
            .map_err(build_error)?;
        if tx.version() != TxVersion::V7
            || bundle.is_some_and(|b| b.input_count() != 0)
            || fee != Some(step.balance().fee_required())
        {
            return Err(build_error(
                "signed PQ transaction differs from its reviewed inputs, fee or version",
            ));
        }
    }
    Ok(())
}

/// A new Ironwood note must be able to pay at least the conventional cost
/// of a single padded withdrawal and leave a relayable PQ output.
pub(crate) fn pq_follow_up_minimum<P: Parameters>(
    params: &P,
    height: BlockHeight,
) -> ZeckResult<u64> {
    let actions = BundlePadding::DEFAULT
        .bundle_type()
        .num_actions(
            orchard::bundle::BundleVersion::ironwood_v3().default_flags(),
            1,
            0,
        )
        .map_err(build_error)?;
    let fee = send_max_fee(
        params,
        height,
        &StandardFeeRule::Zip317,
        ShieldedCounts {
            ironwood: actions,
            ..Default::default()
        },
        true,
    )?;
    Ok(fee.into_u64()
        + zcash_primitives::transaction::fees::transparent::PQ_OUTPUT_DUST_THRESHOLD.into_u64())
}

fn validate_pq_payments<P: Parameters, N>(
    params: &P,
    proposal: &Proposal<StandardFeeRule, N>,
) -> ZeckResult<()> {
    let height = BlockHeight::from(proposal.min_target_height());
    for step in proposal.steps() {
        // Only the selected payment pool matters. An Orchard UA can carry a
        // PQ receiver while receiving shielded funds in Ironwood.
        if planned_pq_output(params, step)?.is_none() {
            continue;
        }
        check_pq_version(params, height, proposal.proposed_version())?;
        let expected = send_max_fee(
            params,
            height,
            proposal.fee_rule(),
            counts(params, height, step)?,
            true,
        )?;
        if step.balance().fee_required() != expected {
            return Err(build_error("PQ sweep fee does not match ZIP 317"));
        }
    }
    Ok(())
}

pub(crate) fn validate_proposal<P: Parameters, N>(
    params: &P,
    proposal: &Proposal<StandardFeeRule, N>,
) -> ZeckResult<()> {
    validate_pq_payments(params, proposal)?;
    validate_zip219(params, proposal)?;
    if params.is_nu_active(NetworkUpgrade::Nu8, proposal.min_target_height().into())
        && mixes_sapling_spends(proposal)
    {
        return Err(build_error(
            "NU8 ZIP 219 requires separate batches for padded Sapling spends",
        ));
    }
    validate_zip218(params, proposal)
}

/// Validate actual serialized bundle sizes, independently of proposal estimates.
pub(crate) fn validate_transaction<P: Parameters>(
    params: &P,
    target_height: BlockHeight,
    tx: &Transaction,
) -> ZeckResult<()> {
    if let Some(bundle) = tx
        .transparent_bundle()
        .filter(|b| !b.pq_outputs().is_empty())
    {
        check_pq_version(params, target_height, Some(tx.version()))?;
        for output in bundle.pq_outputs() {
            crate::address::check_pq_amount(u64::from(output.value()))?;
        }
    }
    if params.is_nu_active(NetworkUpgrade::Nu8, target_height) {
        // Only v7 requires the delta map. Earlier versions can omit a
        // derivable entry even when valueBalanceSapling is nonzero.
        let adds_to_sapling = match tx.version() {
            TxVersion::V7 => tx
                .value_pool_deltas()
                .value_delta(BundleType::SAPLING)
                .is_some_and(|delta| delta.is_negative()),
            _ => tx.sapling_value_balance().is_negative(),
        };
        if adds_to_sapling {
            return Err(build_error("NU8 ZIP 219 prohibits adding value to Sapling"));
        }
        if coinbase::is_coinbase(tx)
            && tx
                .sapling_bundle()
                .is_some_and(|bundle| !bundle.shielded_outputs().is_empty())
        {
            return Err(build_error(
                "NU8 ZIP 219 prohibits Sapling coinbase outputs",
            ));
        }
    }
    if !params.is_nu_active(NetworkUpgrade::Nu7, target_height) {
        return Ok(());
    }
    ShieldedCounts {
        sapling_spends: tx.sapling_bundle().map_or(0, |b| b.shielded_spends().len()),
        sapling_outputs: tx
            .sapling_bundle()
            .map_or(0, |b| b.shielded_outputs().len()),
        orchard: tx.orchard_bundle().map_or(0, |b| b.actions().len()),
        ironwood: tx.ironwood_bundle().map_or(0, |b| b.actions().len()),
        joinsplits: tx.sprout_bundle().map_or(0, |b| b.joinsplits.len()),
    }
    .validate()
}

/// Materialize one independent step for a PCZT builder (which accepts one step).
/// Refuse chained proposals, whose references cannot survive extraction.
pub(crate) fn independent_step<N: Clone>(
    proposal: &Proposal<StandardFeeRule, N>,
    index: usize,
) -> ZeckResult<Proposal<StandardFeeRule, N>> {
    let step = proposal
        .steps()
        .get(index)
        .ok_or_else(|| build_error("missing recovery batch"))?;
    if !step.prior_step_inputs().is_empty() {
        return Err(build_error(
            "recovery batch depends on an earlier transaction",
        ));
    }
    Proposal::multi_step(
        *proposal.fee_rule(),
        proposal.min_target_height(),
        proposal.confirmations_policy(),
        NonEmpty::singleton(step.clone()),
    )
    .map(|p| p.with_proposed_version(proposal.proposed_version()))
    .map_err(build_error)
}

fn balanced_batches<N: Clone>(
    mut notes: Vec<ReceivedNote<N, Note>>,
    marginal: u64,
) -> ZeckResult<Vec<Vec<ReceivedNote<N, Note>>>> {
    if notes.is_empty() {
        return Err(build_error("recovery batch has no selected notes"));
    }
    // A batch with 298 notes plus the mandatory two Sapling outputs fits the
    // Sapling budget. Other pools' padded outputs still fit the global budget.
    // Balance batch lengths to avoid leaving an uneconomic one-note tail.
    let batch_count = notes.len().div_ceil(SAPLING_IO_LIMIT - 2);
    let batch_size = notes.len() / batch_count;
    let larger_batches = notes.len() % batch_count;
    // Distribute fee-paying value, not just note counts. Contiguous chunks
    // can strand near-marginal notes in a batch with no value for output
    // padding even when the complete wallet can pay every batch's fees.
    // Stable value ordering and index tie-breaks make review deterministic.
    notes.sort_by_key(|note| std::cmp::Reverse(u64::from(note.note().value())));
    let mut batches = vec![Vec::new(); batch_count];
    let mut available = std::collections::BinaryHeap::new();
    for index in 0..batch_count {
        available.push(std::cmp::Reverse((0u64, 0usize, index)));
    }
    for note in notes {
        let std::cmp::Reverse((surplus, count, index)) = available
            .pop()
            .expect("batch capacity covers every selected note");
        let surplus = surplus
            .checked_add(u64::from(note.note().value()).saturating_sub(marginal))
            .ok_or_else(|| build_error("batch fee-paying value overflow"))?;
        batches[index].push(note);
        let capacity = batch_size + usize::from(index < larger_batches);
        if count + 1 < capacity {
            available.push(std::cmp::Reverse((surplus, count + 1, index)));
        }
    }
    Ok(batches)
}

pub(crate) struct SkippedBatch {
    pub gross_zatoshis: u64,
    pub reason: String,
}

pub(crate) struct BoundedSendMax<N> {
    pub proposal: Proposal<StandardFeeRule, N>,
    pub skipped: Vec<SkippedBatch>,
}

/// Require every selected input for imported Sapling and donation proposals.
/// If adding a donation makes any batch uneconomic, the HD planner retries
/// without it before deciding which funds can be recovered.
pub(crate) fn bound_send_max<P: Parameters, N: Clone>(
    params: &P,
    proposal: Proposal<StandardFeeRule, N>,
) -> ZeckResult<Proposal<StandardFeeRule, N>> {
    let bounded = bound_send_max_with_skips(params, proposal)?;
    if let Some(skipped) = bounded.skipped.into_iter().next() {
        return Err(ZeckError::BelowDustThreshold(skipped.reason));
    }
    Ok(bounded.proposal)
}

/// Split a send-max proposal into disjoint, independently spendable transactions.
/// NU7 limits padded counts. NU8 also separates padded Sapling spends. Report
/// any unaffordable batch in that split without discarding the other batches.
/// Send-max has no change; an optional donation is apportioned from the reduced
/// net amount after the additional transaction fees, preserving its fraction.
pub(crate) fn bound_send_max_with_skips<P: Parameters, N: Clone>(
    params: &P,
    proposal: Proposal<StandardFeeRule, N>,
) -> ZeckResult<BoundedSendMax<N>> {
    let height = BlockHeight::from(proposal.min_target_height());
    // Splitting can drop zero-valued change or separate inputs by pool. It
    // must never turn a forbidden ZIP 219 proposal into an accepted sweep.
    validate_pq_payments(params, &proposal)?;
    validate_zip219(params, &proposal)?;
    let separate_sapling =
        params.is_nu_active(NetworkUpgrade::Nu8, height) && mixes_sapling_spends(&proposal);
    let mut skipped = Vec::new();
    if !separate_sapling && validate_zip218(params, &proposal).is_ok() {
        return Ok(BoundedSendMax { proposal, skipped });
    }
    let original = proposal.steps().first();
    // An exactly balanced donation split still carries a zero-valued change
    // output (the SDK's change strategy emits one when change is zero). It
    // holds no value, and the batches below are built without change, so it
    // is dropped. Any real change would be value no batch accounts for.
    let has_real_change = original
        .balance()
        .proposed_change()
        .iter()
        .any(|change| change.value() != Zatoshis::ZERO);
    if proposal.steps().len() != 1
        || !original.transparent_inputs().is_empty()
        || !original.prior_step_inputs().is_empty()
        || has_real_change
        || original.transaction_request().payments().is_empty()
        || original.transaction_request().payments().len() > 2
    {
        return Err(build_error(
            "recovery proposal to split is not an independent send-max",
        ));
    }
    let notes = original
        .shielded_inputs()
        .ok_or_else(|| build_error("send-max has no selected notes"))?
        .notes();
    let payments: Vec<_> = original.transaction_request().payments().values().collect();
    let original_net: u64 = payments.iter().try_fold(0u64, |sum, p| {
        sum.checked_add(u64::from(
            p.amount()
                .ok_or_else(|| build_error("payment has no amount"))?,
        ))
        .ok_or_else(|| build_error("payment amount overflow"))
    })?;
    if original_net == 0 {
        return Err(build_error("send-max payment amount is zero"));
    }
    let marginal = u64::from(marginal_fee(params, height));
    let batches = if separate_sapling {
        let (sapling, other) = notes
            .iter()
            .cloned()
            .partition(|note| matches!(note.note(), Note::Sapling(_)));
        let mut batches = balanced_batches(sapling, marginal)?;
        batches.extend(balanced_batches(other, marginal)?);
        batches
    } else {
        balanced_batches(notes.iter().cloned().collect(), marginal)?
    };
    let mut steps = Vec::new();
    for chunk in batches {
        let inputs =
            ShieldedInputs::from_parts(NonEmpty::from_vec(chunk.clone()).expect("nonempty chunk"));
        let gross: u64 = chunk.iter().try_fold(0u64, |sum, n| {
            sum.checked_add(u64::from(n.note().value()))
                .ok_or_else(|| build_error("input value overflow"))
        })?;
        // A balanced candidate preserves the recipient/pool structure, letting
        // the SDK count version-specific padding before computing the real fee.
        let make_step = |fee: Zatoshis| -> ZeckResult<Step<N>> {
            let net = gross
                .checked_sub(u64::from(fee))
                .filter(|n| *n > 0)
                .ok_or_else(|| {
                    ZeckError::BelowDustThreshold(format!(
                        "no funds would remain after the {}-zat ZIP 317 fee",
                        u64::from(fee)
                    ))
                })?;
            let mut remaining = net;
            let mut batch_payments = Vec::new();
            for (i, payment) in payments.iter().enumerate() {
                let amount = if i + 1 == payments.len() {
                    remaining
                } else {
                    ((u128::from(net)
                        * u128::from(u64::from(payment.amount().expect("checked amount"))))
                        / u128::from(original_net)) as u64
                };
                remaining -= amount;
                batch_payments.push(
                    zip321::Payment::new(
                        payment.recipient_address().clone(),
                        Some(Zatoshis::from_u64(amount).map_err(build_error)?),
                        payment.memo().cloned(),
                        payment.label().cloned(),
                        payment.message().cloned(),
                        payment.other_params().to_vec(),
                    )
                    .map_err(build_error)?,
                );
            }
            Step::from_parts(
                &[],
                zip321::TransactionRequest::new(batch_payments).map_err(build_error)?,
                original.payment_pools().clone(),
                vec![],
                Some(inputs.clone()),
                original.anchor_height(),
                vec![],
                TransactionBalance::new(vec![], fee).map_err(build_error)?,
                false,
                params.is_nu_active(NetworkUpgrade::Nu6_3, height),
            )
            .map_err(build_error)
        };
        let candidate = make_step(Zatoshis::ZERO)?;
        let count = counts(params, height, &candidate)?;
        count.validate()?;
        let fee = send_max_fee(
            params,
            height,
            proposal.fee_rule(),
            count,
            candidate.output_in_pool(PoolType::TRANSPARENT),
        )?;
        // Recheck the relay minimum on the actual recipient amount after
        // pricing this batch. Only economic shortfalls are skippable.
        match make_step(fee).and_then(|step| {
            planned_pq_output(params, &step)?;
            Ok(step)
        }) {
            Ok(step) => steps.push(step),
            Err(ZeckError::BelowDustThreshold(reason)) if separate_sapling => {
                let pool = if candidate.input_in_pool(PoolType::SAPLING) {
                    "Sapling"
                } else {
                    "Orchard/Ironwood"
                };
                skipped.push(SkippedBatch {
                    gross_zatoshis: gross,
                    reason: format!("Skipped a separate {pool} batch because {reason}."),
                });
            }
            Err(err) => return Err(err),
        }
    }
    let bounded = Proposal::multi_step(
        *proposal.fee_rule(),
        proposal.min_target_height(),
        proposal.confirmations_policy(),
        NonEmpty::from_vec(steps).ok_or_else(|| {
            ZeckError::BelowDustThreshold(
                "No separate recovery batch clears its fee and recipient minimum.".to_owned(),
            )
        })?,
    )
    .map_err(build_error)?
    .with_proposed_version(proposal.proposed_version());
    validate_proposal(params, &bounded)?;
    Ok(BoundedSendMax {
        proposal: bounded,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sapling_proposal(note_count: usize, height: BlockHeight) -> Proposal<StandardFeeRule, u32> {
        sapling_values_proposal(&vec![100_000; note_count], height, None)
    }

    fn sapling_values_proposal(
        values: &[u64],
        height: BlockHeight,
        destination: Option<zcash_address::ZcashAddress>,
    ) -> Proposal<StandardFeeRule, u32> {
        let note_count = values.len();
        use zcash_client_backend::{
            data_api::wallet::ConfirmationsPolicy,
            wallet::{Note, ReceivedNote},
        };
        let key = sapling_crypto::zip32::ExtendedSpendingKey::master(&[7; 32]).unwrap();
        let (_, address) = key.default_address();
        let recipient = zcash_address::ZcashAddress::try_from_encoded(
            &zcash_keys::encoding::encode_payment_address(
                zcash_address::constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
                &address,
            ),
        )
        .unwrap();
        let recipient = destination.unwrap_or(recipient);
        let output_pool = if recipient.can_receive_as(PoolType::ORCHARD) {
            PoolType::IRONWOOD
        } else {
            PoolType::SAPLING
        };
        let notes: Vec<_> = (0..note_count)
            .map(|i| {
                ReceivedNote::from_parts(
                    i as u32,
                    zcash_primitives::transaction::TxId::from_bytes([9; 32]),
                    i as u16,
                    Note::Sapling(sapling_crypto::Note::from_parts(
                        address,
                        sapling_crypto::value::NoteValue::from_raw(values[i]),
                        sapling_crypto::Rseed::AfterZip212([3; 32]),
                    )),
                    zip32::Scope::External,
                    (i as u64).into(),
                    Some(height - 10),
                    None,
                )
            })
            .collect();
        let fee = u64::from(marginal_fee(
            &zcash_protocol::consensus::MAIN_NETWORK,
            height,
        )) * (note_count.max(2) as u64
            + if output_pool == PoolType::IRONWOOD {
                2
            } else {
                0
            });
        let request = zip321::TransactionRequest::new(vec![zip321::Payment::new(
            recipient,
            Some(Zatoshis::from_u64(values.iter().sum::<u64>() - fee).unwrap()),
            Some(zcash_protocol::memo::MemoBytes::empty()),
            None,
            None,
            vec![],
        )
        .unwrap()])
        .unwrap();
        Proposal::single_step(
            request,
            [(0, output_pool)].into(),
            vec![],
            Some(ShieldedInputs::from_parts(
                NonEmpty::from_vec(notes).unwrap(),
            )),
            height - 3,
            TransactionBalance::new(vec![], Zatoshis::from_u64(fee).unwrap()).unwrap(),
            StandardFeeRule::Zip317,
            height.into(),
            ConfirmationsPolicy::MIN,
            false,
            true,
        )
        .unwrap()
    }

    // SDK 0.25 represents both Orchard and Ironwood notes with Note::Orchard;
    // the stored value pool, not the enum variant, determines their input pool.
    fn multi_pool_proposal(
        pool_counts: [usize; 3],
        height: BlockHeight,
    ) -> Proposal<StandardFeeRule, u32> {
        multi_pool_values(pool_counts, [100_000; 3], height)
    }

    fn multi_pool_values(
        pool_counts: [usize; 3],
        values: [u64; 3],
        height: BlockHeight,
    ) -> Proposal<StandardFeeRule, u32> {
        use orchard::{
            keys::{FullViewingKey, SpendingKey},
            note::{NoteVersion, RandomSeed, Rho},
        };
        use zcash_client_backend::{
            data_api::wallet::ConfirmationsPolicy,
            wallet::{Note, ReceivedNote},
        };
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &params,
            &[11; 32],
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let recipient = usk
            .to_unified_full_viewing_key()
            .default_address(zcash_keys::keys::UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .0;
        let recipient =
            zcash_address::ZcashAddress::try_from_encoded(&recipient.encode(&params)).unwrap();
        let sapling_key = sapling_crypto::zip32::ExtendedSpendingKey::master(&[7; 32]).unwrap();
        let (_, sapling_address) = sapling_key.default_address();
        let orchard_key = SpendingKey::from_bytes([0x2a; 32]).unwrap();
        let orchard_address =
            FullViewingKey::from(&orchard_key).address_at(0u32, zip32::Scope::External);
        let rho = Rho::from_bytes(&[0; 32]).unwrap();
        let mut notes = Vec::new();
        for (pool_index, note_count) in pool_counts.into_iter().enumerate() {
            for _ in 0..note_count {
                let id = notes.len() as u32;
                let mut seed = [0x1b; 32];
                seed[..4].copy_from_slice(&id.to_le_bytes());
                let note = if pool_index == 0 {
                    Note::Sapling(sapling_crypto::Note::from_parts(
                        sapling_address,
                        sapling_crypto::value::NoteValue::from_raw(values[pool_index]),
                        sapling_crypto::Rseed::AfterZip212(seed),
                    ))
                } else {
                    let (version, pool) = if pool_index == 1 {
                        (NoteVersion::V2, orchard::ValuePool::Orchard)
                    } else {
                        (NoteVersion::V3, orchard::ValuePool::Ironwood)
                    };
                    // Retry deterministic seeds when their commitment is invalid.
                    let note = (0u32..)
                        .find_map(|attempt| {
                            seed[4..8].copy_from_slice(&attempt.to_le_bytes());
                            let rseed = RandomSeed::from_bytes(seed, &rho).into_option()?;
                            orchard::Note::from_parts(
                                orchard_address,
                                orchard::value::NoteValue::from_raw(values[pool_index]),
                                rho,
                                rseed,
                                version,
                            )
                            .into_option()
                        })
                        .unwrap();
                    Note::Orchard { note, pool }
                };
                notes.push(ReceivedNote::from_parts(
                    id,
                    zcash_primitives::transaction::TxId::from_bytes([9; 32]),
                    id as u16,
                    note,
                    zip32::Scope::External,
                    (id as u64).into(),
                    Some(height - 10),
                    None,
                ));
            }
        }
        let [sapling, orchard, ironwood] = pool_counts;
        let sapling_actions = if sapling == 0 { 0 } else { sapling.max(2) };
        let orchard_actions = if orchard == 0 { 0 } else { orchard.max(2) };
        let fee = u64::from(marginal_fee(&params, height))
            * (sapling_actions + orchard_actions + ironwood.max(2)) as u64;
        let gross = notes
            .iter()
            .map(|n| u64::from(n.note().value()))
            .sum::<u64>();
        let request = zip321::TransactionRequest::new(vec![zip321::Payment::new(
            recipient,
            Some(Zatoshis::from_u64(gross - fee).unwrap()),
            Some(zcash_protocol::memo::MemoBytes::empty()),
            None,
            None,
            vec![],
        )
        .unwrap()])
        .unwrap();
        Proposal::single_step(
            request,
            [(0, PoolType::IRONWOOD)].into(),
            vec![],
            Some(ShieldedInputs::from_parts(
                NonEmpty::from_vec(notes).unwrap(),
            )),
            height - 3,
            TransactionBalance::new(vec![], Zatoshis::from_u64(fee).unwrap()).unwrap(),
            StandardFeeRule::Zip317,
            height.into(),
            ConfirmationsPolicy::MIN,
            false,
            params.is_nu_active(NetworkUpgrade::Nu6_3, height),
        )
        .unwrap()
    }

    fn assert_multi_pool_batches(
        original: &Proposal<StandardFeeRule, u32>,
        bounded: &Proposal<StandardFeeRule, u32>,
        expected_pool_counts: [usize; 3],
    ) -> u64 {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = BlockHeight::from(bounded.min_target_height());
        validate_proposal(&params, bounded).unwrap();
        let original_step = original.steps().first();
        let original_payment = &original_step.transaction_request().payments()[&0];
        let mut selected: std::collections::BTreeMap<_, _> = original_step
            .shielded_inputs()
            .unwrap()
            .notes()
            .iter()
            .map(|n| (*n.internal_note_id(), n))
            .collect();
        let mut observed_pool_counts = [0; 3];
        let mut total_fee = 0;
        let mut total_output = 0;
        for (index, step) in bounded.steps().iter().enumerate() {
            let independent = independent_step(bounded, index).unwrap();
            validate_proposal(&params, &independent).unwrap();
            assert_eq!(independent.steps().len(), 1);
            let mut step_gross = 0;
            for note in step.shielded_inputs().unwrap().notes() {
                assert!(
                    selected.remove(note.internal_note_id()) == Some(note),
                    "each selected note and its pool must be preserved exactly once"
                );
                step_gross += u64::from(note.note().value());
            }
            let pools = [PoolType::SAPLING, PoolType::ORCHARD, PoolType::IRONWOOD];
            let step_inputs = pools.map(|pool| step.input_count_in_pool(pool));
            for (observed, count) in observed_pool_counts.iter_mut().zip(step_inputs) {
                *observed += count;
            }
            let [sapling, orchard, ironwood] = step_inputs;
            let expected_sapling_spends = if sapling == 0 { 0 } else { sapling.max(1) };
            let expected_sapling_outputs = if sapling == 0 { 0 } else { 2 };
            let expected_orchard = if orchard == 0 { 0 } else { orchard.max(2) };
            let expected_ironwood = ironwood.max(2);
            let padded = counts(&params, height, step).unwrap();
            assert_eq!(padded.sapling_spends, expected_sapling_spends);
            assert_eq!(padded.sapling_outputs, expected_sapling_outputs);
            assert_eq!(padded.orchard, expected_orchard);
            assert_eq!(padded.ironwood, expected_ironwood);
            assert!(padded.sapling_spends + padded.sapling_outputs <= SAPLING_IO_LIMIT);
            assert!(padded.orchard <= ORCHARD_ACTION_LIMIT);
            assert!(padded.ironwood <= ORCHARD_ACTION_LIMIT);
            assert!(
                padded.sapling_spends + padded.sapling_outputs + padded.orchard + padded.ironwood
                    <= GLOBAL_SHIELDED_LIMIT
            );
            assert!(step.prior_step_inputs().is_empty());
            assert!(step.balance().proposed_change().is_empty());
            assert_eq!(step.payment_pools(), original_step.payment_pools());
            assert_eq!(step.output_count_in_pool(PoolType::IRONWOOD), 1);
            assert_eq!(step.output_count_in_pool(PoolType::ORCHARD), 0);
            let payment = &step.transaction_request().payments()[&0];
            assert_eq!(
                payment.recipient_address(),
                original_payment.recipient_address()
            );
            assert_eq!(payment.memo(), original_payment.memo());
            let fee = u64::from(step.balance().fee_required());
            let expected_fee = u64::from(marginal_fee(&params, height))
                * (expected_sapling_spends.max(expected_sapling_outputs)
                    + expected_orchard
                    + expected_ironwood) as u64;
            assert_eq!(fee, expected_fee);
            let output = u64::from(payment.amount().unwrap());
            assert_eq!(output + fee, step_gross);
            total_output += output;
            total_fee += fee;
        }
        assert!(selected.is_empty(), "no selected note may be dropped");
        assert_eq!(observed_pool_counts, expected_pool_counts);
        assert_eq!(
            total_output + total_fee,
            expected_pool_counts.iter().sum::<usize>() as u64 * 100_000
        );
        assert_eq!(
            crate::service::proposal_fee_zatoshis(bounded).unwrap(),
            total_fee
        );
        total_fee
    }

    fn pq_address(orchard: Option<orchard::Address>) -> zcash_address::ZcashAddress {
        use zcash_address::unified::{PqP2shReceiver, PqScheme};
        zcash_keys::address::UnifiedAddress::from_pq_p2sh_receiver(
            orchard,
            PqP2shReceiver::from_parts(PqScheme::BONSAI, [7; 32]),
            None,
            None,
        )
        .to_zcash_address(zcash_protocol::consensus::NetworkType::Main)
    }

    fn pq_proposal(
        values: &[u64],
        height: BlockHeight,
        recipient: zcash_address::ZcashAddress,
        fee: u64,
        donation: u64,
    ) -> Proposal<StandardFeeRule, u32> {
        let template = sapling_values_proposal(values, height, None);
        let step = template.steps().first();
        let mut payments = vec![];
        let mut pools = std::collections::BTreeMap::new();
        if donation != 0 {
            payments.push(
                zip321::Payment::new(
                    multi_pool_proposal([0, 0, 1], height)
                        .steps()
                        .first()
                        .transaction_request()
                        .payments()[&0]
                        .recipient_address()
                        .clone(),
                    Some(Zatoshis::from_u64(donation).unwrap()),
                    Some(zcash_protocol::memo::MemoBytes::empty()),
                    None,
                    None,
                    vec![],
                )
                .unwrap(),
            );
            pools.insert(0, PoolType::IRONWOOD);
        }
        pools.insert(payments.len(), PoolType::TRANSPARENT);
        payments.push(
            zip321::Payment::new(
                recipient,
                Some(Zatoshis::from_u64(values.iter().sum::<u64>() - fee - donation).unwrap()),
                None,
                None,
                None,
                vec![],
            )
            .unwrap(),
        );
        Proposal::single_step(
            zip321::TransactionRequest::new(payments).unwrap(),
            pools,
            vec![],
            step.shielded_inputs().cloned(),
            step.anchor_height().unwrap(),
            TransactionBalance::new(vec![], Zatoshis::from_u64(fee).unwrap()).unwrap(),
            StandardFeeRule::Zip317,
            height.into(),
            template.confirmations_policy(),
            false,
            true,
        )
        .unwrap()
        .with_proposed_version(Some(TxVersion::V7))
    }

    #[test]
    fn pq_send_max_checks_activation_version_dust_and_exact_fee_without_splitting() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let proposal = |height, gross, fee| pq_proposal(&[gross], height, pq_address(None), fee, 0);
        let valid = proposal(height, 4_057, 4_000);
        validate_proposal(&params, &valid).unwrap();
        for version in [None, Some(TxVersion::V6)] {
            assert!(bound_send_max(&params, valid.clone().with_proposed_version(version)).is_err());
        }
        assert_eq!(bound_send_max(&params, valid).unwrap().steps().len(), 1);
        for invalid in [
            proposal(height - 1, 4_057, 4_000),
            proposal(height, 4_056, 4_000),
            proposal(height, 100_000, 3_999),
            proposal(height, 100_000, 4_001),
        ] {
            assert!(validate_proposal(&params, &invalid).is_err());
            assert!(bound_send_max(&params, invalid).is_err());
        }
    }

    #[test]
    fn signed_pq_output_is_checked_at_the_inclusion_height() {
        use zcash_primitives::transaction::TransactionData;
        use zcash_protocol::value::ZatBalance;
        use zcash_transparent::bundle::{self, OutPoint, TxIn};

        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        for amount in [56, 57] {
            let transparent = bundle::Bundle::from_parts(
                vec![TxIn::from_parts(
                    OutPoint::new([9; 32], 0),
                    Default::default(),
                    u32::MAX,
                )],
                vec![],
                vec![],
                vec![pq::Output::new(
                    Zatoshis::from_u64(amount).unwrap(),
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_bytes([7; 32]),
                )],
                bundle::Authorized,
            );
            let tx = TransactionData::from_parts_v7_balanced(
                BranchId::Nu8,
                0,
                height,
                ZatBalance::from_u64(2_000).unwrap(),
                |_| Some(Zatoshis::from_u64(amount + 2_000).unwrap()),
                Zatoshis::ZERO,
                Some(transparent),
                None,
                None,
                None,
            )
            .unwrap()
            .freeze()
            .unwrap();
            assert!(validate_transaction(&params, height - 1, &tx).is_err());
            assert_eq!(
                validate_transaction(&params, height, &tx).is_ok(),
                amount == 57
            );
        }
    }

    #[test]
    fn pq_receiver_never_overrides_orchard_delivery() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let sk = orchard::keys::SpendingKey::from_bytes([0x2a; 32]).unwrap();
        let orchard =
            orchard::keys::FullViewingKey::from(&sk).address_at(0u32, zip32::Scope::External);
        let recipient = pq_address(Some(orchard));
        let shielded = sapling_values_proposal(&[100_000], height, Some(recipient.clone()));
        validate_proposal(&params, &shielded).unwrap();
        let transparent = pq_proposal(&[100_000], height, recipient, 4_000, 0);
        assert!(bound_send_max(&params, transparent).is_err());
    }

    #[test]
    fn pq_batches_preserve_v7_and_charge_for_each_output_with_or_without_donation() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let recipient = pq_address(None);
        for (donation, extra_actions) in [(0, 2), (100_000, 4)] {
            let original = pq_proposal(
                &[100_000; 299],
                height,
                recipient.clone(),
                (299 + extra_actions) * 1_000,
                donation,
            );
            let bounded = bound_send_max(&params, original).unwrap();
            assert_eq!(bounded.steps().len(), 2);
            for (i, step) in bounded.steps().iter().enumerate() {
                let independent = independent_step(&bounded, i).unwrap();
                assert_eq!(independent.proposed_version(), Some(TxVersion::V7));
                validate_proposal(&params, &independent).unwrap();
                let spends = step.input_count_in_pool(PoolType::SAPLING) as u64;
                let fee = u64::from(step.balance().fee_required());
                assert_eq!(fee, (spends + extra_actions) * 1_000);
                let payments = step.transaction_request().payments();
                let payment = &payments[&usize::from(donation > 0)];
                assert_eq!(payment.recipient_address(), &recipient);
                assert!(payment.memo().is_none());
                if donation > 0 {
                    assert!(payments[&0].memo().is_some());
                }
                assert_eq!(
                    payments
                        .values()
                        .map(|p| u64::from(p.amount().unwrap()))
                        .sum::<u64>()
                        + fee,
                    spends * 100_000
                );
            }
        }
    }

    #[test]
    fn pq_dust_is_checked_after_repricing_every_batch() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let mut values = [1_001; 299];
        values[..2].fill(2_900);
        // A single output receives 2,097 zats, but two independent outputs
        // would receive only 49 and 48 after paying both batches' fees.
        let original = pq_proposal(&values, height, pq_address(None), 301_000, 0);
        validate_pq_payments(&params, &original).unwrap();
        assert!(matches!(
            bound_send_max(&params, original),
            Err(ZeckError::BelowDustThreshold(_))
        ));
    }

    #[test]
    fn nu8_separates_padded_sapling_withdrawals_and_permits_internal_transfers() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        validate_proposal(&params, &sapling_proposal(2, height)).unwrap();
        for (pools, batches) in [([1, 1, 0], 2), ([1, 0, 1], 2), ([299, 1, 1], 3)] {
            let original = multi_pool_proposal(pools, height);
            assert!(validate_proposal(&params, &original).is_err());
            let bounded = bound_send_max(&params, original.clone()).unwrap();
            assert_eq!(bounded.steps().len(), batches);
            assert_multi_pool_batches(&original, &bounded, pools);
            for step in bounded.steps() {
                if counts(&params, height, step).unwrap().sapling_outputs > 0 {
                    assert!(!has_non_sapling_inputs(step));
                }
            }
        }
        let before = multi_pool_proposal([1, 1, 1], height - 1);
        assert_eq!(bound_send_max(&params, before).unwrap().steps().len(), 1);
    }

    #[test]
    fn nu8_uneconomic_sapling_does_not_block_orchard_or_ironwood() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        for pools in [[1, 1, 0], [1, 0, 1]] {
            for value in [3_000, 4_000, 4_001] {
                let original = multi_pool_values(pools, [value, 100_000, 100_000], height);
                let bounded = bound_send_max_with_skips(&params, original).unwrap();
                let recovered = &bounded.proposal;
                validate_proposal(&params, recovered).unwrap();
                if value > 4_000 {
                    assert!(bounded.skipped.is_empty());
                    assert_eq!(recovered.steps().len(), 2);
                    continue;
                }
                assert_eq!(bounded.skipped.len(), 1);
                assert_eq!(bounded.skipped[0].gross_zatoshis, value);
                assert!(bounded.skipped[0].reason.contains("Sapling"));
                assert_eq!(recovered.steps().len(), 1);
                let step = recovered.steps().first();
                assert!(!step.input_in_pool(PoolType::SAPLING));
                let inputs = step.shielded_inputs().unwrap().notes();
                assert_eq!(inputs.len(), 1);
                assert_eq!(*inputs.first().internal_note_id(), 1);
                let fee = if pools[1] > 0 { 4_000 } else { 2_000 };
                assert_eq!(
                    crate::service::proposal_fee_zatoshis(recovered).unwrap(),
                    fee
                );
                assert_eq!(
                    step.transaction_request().payments()[&0]
                        .amount()
                        .unwrap()
                        .into_u64(),
                    100_000 - fee
                );
            }
        }
        // The combined proposal can afford 6,000 zats, but neither separate
        // batch can pay its 4,000-zat fee. Skip the account, never panic.
        let original = multi_pool_values([1, 1, 0], [3_500; 3], height);
        assert!(matches!(
            bound_send_max_with_skips(&params, original),
            Err(ZeckError::BelowDustThreshold(_))
        ));
    }

    #[test]
    fn nu8_mixed_pq_batches_check_dust_and_retry_without_donation() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        for (sapling, donation, fee) in [(4_056, 0, 6_000), (4_057, 0, 6_000), (4_057, 500, 8_000)]
        {
            let inputs = multi_pool_values([1, 1, 0], [sapling, 100_000, 0], height);
            let pq = pq_proposal(
                &[sapling + 100_000],
                height,
                pq_address(None),
                fee,
                donation,
            );
            let payment = pq.steps().first();
            let mixed = Proposal::single_step(
                payment.transaction_request().clone(),
                payment.payment_pools().clone(),
                vec![],
                inputs.steps().first().shielded_inputs().cloned(),
                payment.anchor_height().unwrap(),
                payment.balance().clone(),
                StandardFeeRule::Zip317,
                height.into(),
                pq.confirmations_policy(),
                false,
                true,
            )
            .unwrap()
            .with_proposed_version(Some(TxVersion::V7));
            if donation > 0 {
                // The shielded donation would strand the otherwise relayable
                // Sapling withdrawal. Reject that split so HD can fall back.
                assert!(matches!(
                    bound_send_max(&params, mixed),
                    Err(ZeckError::BelowDustThreshold(_))
                ));
                continue;
            }
            let bounded = bound_send_max_with_skips(&params, mixed).unwrap();
            assert_eq!(bounded.proposal.proposed_version(), Some(TxVersion::V7));
            if sapling == 4_056 {
                assert_eq!(bounded.proposal.steps().len(), 1);
                assert_eq!(bounded.skipped[0].gross_zatoshis, sapling);
                assert!(bounded.skipped[0].reason.contains("relay minimum"));
            } else {
                assert_eq!(bounded.proposal.steps().len(), 2);
                assert!(bounded.skipped.is_empty());
            }
        }
    }

    #[test]
    fn nu8_blocks_transparent_shielding_to_sapling_at_testnet_activation() {
        let params = zcash_protocol::consensus::TEST_NETWORK;
        let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let template = crate::service::leg_fee_pin_tests::offline_proposal::<u32>(3_000);
        assert!(template.steps().first().change_in_pool(PoolType::SAPLING));
        for height in [activation - 1, activation] {
            let proposal = Proposal::multi_step(
                *template.fee_rule(),
                height.into(),
                template.confirmations_policy(),
                template.steps().clone(),
            )
            .unwrap();
            assert_eq!(
                validate_proposal(&params, &proposal).is_ok(),
                height < activation
            );
        }
    }

    #[test]
    fn nu8_rejects_mixed_sapling_payments_and_change_before_splitting() {
        use zcash_client_backend::fees::ChangeValue;
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        for height in [activation - 1, activation] {
            let template = multi_pool_proposal([299, 1, 0], height);
            let step = template.steps().first();
            for (pool, change) in [
                (PoolType::SAPLING, vec![]),
                // Splitting normally drops this explicit zero-valued change.
                (
                    PoolType::IRONWOOD,
                    vec![ChangeValue::sapling(Zatoshis::ZERO, None)],
                ),
            ] {
                let proposal = Proposal::single_step(
                    step.transaction_request().clone(),
                    [(0, pool)].into(),
                    vec![],
                    step.shielded_inputs().cloned(),
                    step.anchor_height().unwrap(),
                    TransactionBalance::new(change, step.balance().fee_required()).unwrap(),
                    StandardFeeRule::Zip317,
                    height.into(),
                    template.confirmations_policy(),
                    false,
                    true,
                )
                .unwrap();
                if height < activation {
                    assert_eq!(bound_send_max(&params, proposal).unwrap().steps().len(), 2);
                } else {
                    assert!(validate_proposal(&params, &proposal)
                        .unwrap_err()
                        .to_string()
                        .contains("ZIP 219"));
                    assert!(bound_send_max(&params, proposal)
                        .unwrap_err()
                        .to_string()
                        .contains("ZIP 219"));
                }
            }
        }
    }

    #[test]
    fn nu8_checks_signed_sapling_balance_and_coinbase_outputs() {
        use sapling_crypto::{
            bundle::{Authorized, Bundle, OutputDescription},
            note::ExtractedNoteCommitment,
            value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
        };
        use zcash_primitives::transaction::TransactionData;
        use zcash_protocol::value::ZatBalance;
        use zcash_transparent::bundle::{self, OutPoint, TxIn};

        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        // Only the signed transaction's public fields are inspected here.
        // Proofs, signatures and ciphertext are inert fixture bytes.
        let output = OutputDescription::from_parts(
            ValueCommitment::derive(
                NoteValue::from_raw(0),
                ValueCommitTrapdoor::from_bytes([1; 32]).unwrap(),
            ),
            ExtractedNoteCommitment::from_bytes(&[0; 32]).unwrap(),
            [0; 32].into(),
            [0; 580],
            [0; 80],
            [0; 192],
        );
        let sapling = |balance| {
            Bundle::from_parts(
                vec![],
                vec![output.clone(), output.clone()],
                ZatBalance::from_i64(balance).unwrap(),
                Authorized {
                    binding_sig: [0; 64].into(),
                },
            )
        };
        let transparent = |prevout| {
            Some(bundle::Bundle::from_legacy_parts(
                vec![TxIn::from_parts(prevout, Default::default(), u32::MAX)],
                vec![],
                bundle::Authorized,
            ))
        };
        for (balance, prevout, allowed) in [
            (-1, OutPoint::new([1; 32], 0), false),
            (0, OutPoint::NULL, false),
            (0, OutPoint::new([1; 32], 0), true),
            (1, OutPoint::new([1; 32], 0), true),
        ] {
            let tx = TransactionData::from_parts_v6(
                BranchId::Nu8,
                0,
                height,
                transparent(prevout),
                sapling(balance),
                None,
                None,
            )
            .freeze()
            .unwrap();
            validate_transaction(&params, height - 1, &tx).unwrap();
            assert_eq!(validate_transaction(&params, height, &tx).is_ok(), allowed);
        }
        let tx = TransactionData::from_parts_v7_balanced(
            BranchId::Nu8,
            0,
            height,
            ZatBalance::from_i64(5_000).unwrap(),
            |_| Some(Zatoshis::const_from_u64(5_000)),
            Zatoshis::ZERO,
            transparent(OutPoint::new([1; 32], 0)),
            sapling(-1),
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();
        assert!(validate_transaction(&params, height, &tx)
            .unwrap_err()
            .to_string()
            .contains("ZIP 219"));
    }

    #[test]
    fn orchard_only_recovery_counts_ironwood_output_padding_and_retains_notes() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let original = multi_pool_proposal([0, 329, 0], height);
        let initial = counts(&params, height, original.steps().first()).unwrap();
        assert_eq!((initial.orchard, initial.ironwood), (329, 2));
        assert!(initial.orchard <= ORCHARD_ACTION_LIMIT);
        assert!(validate_proposal(&params, &original).is_err());
        let bounded = bound_send_max(&params, original.clone()).unwrap();
        assert_eq!(bounded.steps().len(), 2);
        assert_eq!(
            assert_multi_pool_batches(&original, &bounded, [0, 329, 0]),
            (329 + 4) * 5_000
        );
    }

    #[test]
    fn ironwood_only_recovery_retains_pool_and_prices_every_batch() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let original = multi_pool_proposal([0, 0, 331], height);
        let initial = counts(&params, height, original.steps().first()).unwrap();
        assert_eq!((initial.orchard, initial.ironwood), (0, 331));
        assert!(validate_proposal(&params, &original).is_err());
        let bounded = bound_send_max(&params, original.clone()).unwrap();
        assert_eq!(bounded.steps().len(), 2);
        assert_eq!(
            assert_multi_pool_batches(&original, &bounded, [0, 0, 331]),
            331 * 5_000
        );
    }

    #[test]
    fn mixed_pool_recovery_splits_global_overflow_without_losing_pool_identity() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let original = multi_pool_proposal([100, 100, 129], height);
        let initial = counts(&params, height, original.steps().first()).unwrap();
        assert_eq!(
            (
                initial.sapling_spends,
                initial.sapling_outputs,
                initial.orchard,
                initial.ironwood
            ),
            (100, 2, 100, 129)
        );
        // Every individual pool fits; only the padded global total (331) overflows.
        assert!(initial.sapling_spends + initial.sapling_outputs <= SAPLING_IO_LIMIT);
        assert!(initial.orchard <= ORCHARD_ACTION_LIMIT);
        assert!(initial.ironwood <= ORCHARD_ACTION_LIMIT);
        assert!(validate_proposal(&params, &original).is_err());
        let bounded = bound_send_max(&params, original.clone()).unwrap();
        assert_eq!(bounded.steps().len(), 2);
        for step in bounded.steps() {
            for pool in [PoolType::SAPLING, PoolType::ORCHARD, PoolType::IRONWOOD] {
                assert!(step.input_count_in_pool(pool) > 0);
            }
        }
        assert_eq!(
            assert_multi_pool_batches(&original, &bounded, [100, 100, 129]),
            329 * 5_000
        );
    }

    #[test]
    fn real_multi_pool_proposals_observe_padded_limits_at_nu7_activation() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        for pool_counts in [[0, 328, 0], [0, 0, 330], [100, 100, 128]] {
            let original = multi_pool_proposal(pool_counts, activation);
            let bounded = bound_send_max(&params, original.clone()).unwrap();
            assert_eq!(bounded.steps().len(), 1);
            assert_multi_pool_batches(&original, &bounded, pool_counts);
        }
        for pool_counts in [[0, 329, 0], [0, 0, 331], [100, 100, 129]] {
            let original = multi_pool_proposal(pool_counts, activation - 1);
            assert!(validate_proposal(&params, &original).is_ok());
            let bounded = bound_send_max(&params, original.clone()).unwrap();
            assert_eq!(bounded.steps().len(), 1);
            assert!(
                bounded.steps().first().shielded_inputs().unwrap().notes()
                    == original.steps().first().shielded_inputs().unwrap().notes()
            );
            assert_eq!(
                bounded.steps().first().balance(),
                original.steps().first().balance()
            );
        }
    }

    #[test]
    fn large_recovery_retains_every_input_and_prices_every_batch() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let proposal = sapling_proposal(901, height);
        assert!(validate_proposal(&params, &proposal).is_err());
        let bounded = bound_send_max(&params, proposal).unwrap();
        assert_eq!(bounded.steps().len(), 4);
        validate_proposal(&params, &bounded).unwrap();
        let mut ids: Vec<_> = bounded
            .steps()
            .iter()
            .flat_map(|s| {
                s.shielded_inputs()
                    .unwrap()
                    .notes()
                    .iter()
                    .map(|n| *n.internal_note_id())
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (0..901).collect::<Vec<_>>());
        let mut total = 0u64;
        for (index, step) in bounded.steps().iter().enumerate() {
            let independent = independent_step(&bounded, index).unwrap();
            assert_eq!(independent.steps().len(), 1);
            let fee = u64::from(step.balance().fee_required());
            assert_eq!(
                fee,
                step.shielded_inputs().unwrap().notes().len() as u64 * 5_000
            );
            let payment = step.transaction_request().payments().get(&0).unwrap();
            assert!(payment.memo().is_some());
            total += u64::from(payment.amount().unwrap()) + fee;
        }
        assert_eq!(total, 901 * 100_000);
    }

    #[test]
    fn batching_distributes_value_to_pay_cross_pool_output_padding() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &params,
            &[11; 32],
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let recipient = usk
            .to_unified_full_viewing_key()
            .default_address(zcash_keys::keys::UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .0;
        let recipient =
            zcash_address::ZcashAddress::try_from_encoded(&recipient.encode(&params)).unwrap();
        let mut values = vec![5_001; 299];
        values[0] = 100_000;
        values[1] = 100_000;
        let proposal = sapling_values_proposal(&values, height, Some(recipient));
        let bounded = bound_send_max(&params, proposal).unwrap();
        assert_eq!(bounded.steps().len(), 2);
        let mut accounted = 0;
        for step in bounded.steps() {
            assert_eq!(
                step.shielded_inputs()
                    .unwrap()
                    .notes()
                    .iter()
                    .filter(|n| u64::from(n.note().value()) == 100_000)
                    .count(),
                1
            );
            assert_eq!(step.payment_pools()[&0], PoolType::IRONWOOD);
            accounted += u64::from(step.transaction_request().payments()[&0].amount().unwrap())
                + u64::from(step.balance().fee_required());
        }
        assert_eq!(accounted, values.iter().sum::<u64>());

        // After the fee reduction, even sub-5,000 notes contribute to the
        // surplus. Place the second and third notes together so both batches
        // can cover their two extra Ironwood output actions.
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let recipient = bounded.steps().first().transaction_request().payments()[&0]
            .recipient_address()
            .clone();
        let mut values = vec![1_001; 299];
        values[..3].copy_from_slice(&[4_500, 2_450, 2_300]);
        let proposal = sapling_values_proposal(&values, height, Some(recipient));
        let bounded = bound_send_max(&params, proposal).unwrap();
        assert_eq!(bounded.steps().len(), 2);
        assert_eq!(
            crate::service::proposal_fee_zatoshis(&bounded).unwrap(),
            303 * 1_000
        );
    }

    /// A two-payment donation split over 901 notes at NU7 activation. With
    /// `change` set, the balance carries one Sapling change output of that
    /// value, taken from the recipient's payment so the proposal balances.
    fn donation_split_proposal(
        change: Option<u64>,
    ) -> (Proposal<StandardFeeRule, u32>, u64, zip321::Payment) {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let template = sapling_proposal(901, height);
        let step = template.steps().first();
        let payment = step.transaction_request().payments().get(&0).unwrap();
        let net = u64::from(payment.amount().unwrap());
        let donation = net / 10;
        let make_payment = |amount| {
            zip321::Payment::new(
                payment.recipient_address().clone(),
                Some(Zatoshis::from_u64(amount).unwrap()),
                payment.memo().cloned(),
                None,
                None,
                vec![],
            )
            .unwrap()
        };
        let original = Proposal::single_step(
            zip321::TransactionRequest::new(vec![
                make_payment(donation),
                make_payment(net - donation - change.unwrap_or(0)),
            ])
            .unwrap(),
            [(0, PoolType::SAPLING), (1, PoolType::SAPLING)].into(),
            vec![],
            step.shielded_inputs().cloned(),
            step.anchor_height().unwrap(),
            TransactionBalance::new(
                change
                    .map(|value| {
                        zcash_client_backend::fees::ChangeValue::sapling(
                            Zatoshis::from_u64(value).unwrap(),
                            None,
                        )
                    })
                    .into_iter()
                    .collect(),
                step.balance().fee_required(),
            )
            .unwrap(),
            StandardFeeRule::Zip317,
            height.into(),
            template.confirmations_policy(),
            false,
            true,
        )
        .unwrap();
        (original, donation, payment.clone())
    }

    fn assert_donation_preserved(
        bounded: &Proposal<StandardFeeRule, u32>,
        donation: u64,
        payment: &zip321::Payment,
    ) {
        let mut donated = 0;
        let mut delivered = 0;
        for step in bounded.steps() {
            let payments = step.transaction_request().payments();
            donated += u64::from(payments[&0].amount().unwrap());
            delivered += u64::from(payments[&1].amount().unwrap());
            assert_eq!(payments[&1].memo(), payment.memo());
            assert_eq!(
                payments[&1].recipient_address(),
                payment.recipient_address()
            );
        }
        assert_eq!(donated, donation);
        assert_eq!(
            donated + delivered + crate::service::proposal_fee_zatoshis(bounded).unwrap(),
            901 * 100_000
        );
    }

    #[test]
    fn bounded_batches_preserve_donation_and_recipient_memos() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let (original, donation, payment) = donation_split_proposal(None);
        let bounded = bound_send_max(&params, original).unwrap();
        assert_donation_preserved(&bounded, donation, &payment);
    }

    /// The real donation split comes from `propose_transfer`, whose change
    /// strategy emits a zero-valued change output when the transaction
    /// balances exactly. Refusing it would leave every oversized sweep with
    /// a donation unproposable after NU7.
    #[test]
    fn zero_valued_change_from_a_balanced_donation_split_is_batched() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let (original, donation, payment) = donation_split_proposal(Some(0));
        let bounded = bound_send_max(&params, original)
            .expect("zero-valued change carries no value and must not block batching");
        assert!(bounded.steps().len() > 1);
        assert_donation_preserved(&bounded, donation, &payment);
    }

    /// Real change is value the batches would not account for, so it is
    /// still refused.
    #[test]
    fn nonzero_change_still_refuses_batching() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let (original, _, _) = donation_split_proposal(Some(1));
        assert!(bound_send_max(&params, original).is_err());
    }

    #[test]
    fn activation_boundary_changes_batching_without_dropping_notes() {
        let params = zcash_protocol::consensus::MAIN_NETWORK;
        let activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        assert_eq!(
            bound_send_max(&params, sapling_proposal(299, activation - 1))
                .unwrap()
                .steps()
                .len(),
            1
        );
        assert_eq!(
            bound_send_max(&params, sapling_proposal(298, activation))
                .unwrap()
                .steps()
                .len(),
            1
        );
        assert_eq!(
            bound_send_max(&params, sapling_proposal(299, activation))
                .unwrap()
                .steps()
                .len(),
            2
        );
    }

    #[test]
    fn pool_and_combined_boundaries_include_padding() {
        assert!(ShieldedCounts {
            sapling_spends: 298,
            sapling_outputs: 2,
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(ShieldedCounts {
            sapling_spends: 299,
            sapling_outputs: 2,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ShieldedCounts {
            orchard: 330,
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(ShieldedCounts {
            orchard: 331,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ShieldedCounts {
            sapling_spends: 298,
            sapling_outputs: 2,
            orchard: 30,
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(ShieldedCounts {
            sapling_spends: 298,
            sapling_outputs: 2,
            orchard: 31,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ShieldedCounts {
            orchard: 200,
            ironwood: 200,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ShieldedCounts {
            joinsplits: 1,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ShieldedCounts {
            sapling_spends: usize::MAX,
            sapling_outputs: 2,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}
