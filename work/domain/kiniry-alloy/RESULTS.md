# Results: the PQ-TFTP domain model in Alloy

Run by `check.sh` on ndist.sigillogic.com as ndist, 2026-12-08T22:03Z.  Alloy: 6.2.0.  Java: openjdk version "21.0.13.1" 2026-11-17 LTS.

| Module | Command | Expected | Observed | Note | Verdict |
|---|---|---|---|---|---|
| transfer.als | `Show_WriteWithOack` | instance | instance |  | PASS |
| transfer.als | `Show_ReadWithoutOptions` | instance | instance |  | PASS |
| transfer.als | `Claim_SenderAndReceiverPartitionTheParties` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Claim_DeviceReceivesOnARead` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Finding_EndpointHasOneTransportAddress` | counterexample | counterexample |  | PASS |
| transfer.als | `Claim_FreshTIDsKeepTransfersApart` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Finding_TIDsAloneKeepTransfersApart` | counterexample | counterexample |  | PASS |
| transfer.als | `Finding_AckZeroAnswersOnlyOptionFreeWrq` | counterexample | counterexample |  | PASS |
| transfer.als | `Claim_FirstReplyIsOneOfThree` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Claim_OnlyTheFinalBlockIsShort` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Claim_BlocksCarryTheFile` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Claim_MultipleEndsWithEmptyBlock` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Claim_NoWrapIsASizeBound` | no counterexample | no counterexample |  | PASS |
| transfer.als | `Finding_ATransferHasOneOutcome` | counterexample | counterexample |  | PASS |
| transfer.als | `Show_ReceiverCompletedSenderAbandoned` | instance | instance |  | PASS |
| transfer.als | `Finding_SenderCompletesOnlyIfReceiverDoes` | counterexample | counterexample |  | PASS |
| transfer.als | `Claim_ExhaustionIsAbandoned` | no counterexample | no counterexample |  | PASS |
| transfer.als | | | | 17 commands in 7 s | |
| progress.als | `Show_RetransmitThenProgress` | instance | instance |  | PASS |
| progress.als | `Show_GiveUp` | instance | instance |  | PASS |
| progress.als | `Claim_Lockstep` | no counterexample | no counterexample |  | PASS |
| progress.als | `Claim_RetransmissionsBounded` | no counterexample | no counterexample |  | PASS |
| progress.als | `Claim_TimeoutStaysInBounds` | no counterexample | no counterexample |  | PASS |
| progress.als | `Claim_ArmedIsLatest` | no counterexample | no counterexample |  | PASS |
| progress.als | `Claim_NoGenerationActedOnTwice` | no counterexample | no counterexample |  | PASS |
| progress.als | `Claim_NeverResendsAnAcknowledgedBlock` | no counterexample | no counterexample |  | PASS |
| progress.als | `Needed_ArmedClause` | counterexample | counterexample |  | PASS |
| progress.als | | | | 9 commands in 150 s | |
| pq.als | `Show_EstablishedHandshake` | instance | instance |  | PASS |
| pq.als | `Show_OneSessionTwoTransfers` | instance | instance |  | PASS |
| pq.als | `Show_TwoDevicesFetchOneProtectedFile` | instance | instance |  | PASS |
| pq.als | `Show_AlteredKeminit` | instance | instance |  | PASS |
| pq.als | `Show_AlteredRequest` | instance | instance |  | PASS |
| pq.als | `Claim_ConfirmationAuthenticatesTheServer` | no counterexample | no counterexample |  | PASS |
| pq.als | `Claim_AlteredKeminitFailsConfirmation` | no counterexample | no counterexample |  | PASS |
| pq.als | `Finding_EveryAlterationChangesTheKeys` | counterexample | counterexample |  | PASS |
| pq.als | `Claim_AlteredMeaningChangesTheKeys` | no counterexample | no counterexample |  | PASS |
| pq.als | `Claim_TransfersOfASessionHaveDistinctKeys` | no counterexample | no counterexample |  | PASS |
| pq.als | `Needed_FreshNonceClause` | counterexample | counterexample |  | PASS |
| pq.als | `Claim_AuthenticatedTransferBeginsWithOack` | no counterexample | no counterexample |  | PASS |
| pq.als | | | | 12 commands in 10 s | |
| firmware.als | `Show_UpdateCommitted` | instance | instance |  | PASS |
| firmware.als | `Show_TrialRevertedAfterAllTrials` | instance | instance |  | PASS |
| firmware.als | `Show_Rollback` | instance | instance |  | PASS |
| firmware.als | `Claim_HeaderClaimsJudgedAfterSignature` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Finding_CurrentRecordIsDefined` | counterexample | counterexample |  | PASS |
| firmware.als | `Claim_CurrentRecordIsDefinedByTheDesign` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Claim_FloorNeverFalls` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Claim_FloorNeedsOnlyOneGuard` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Needed_AnEpochGuard` | counterexample | counterexample |  | PASS |
| firmware.als | `Claim_ActiveSlotStaysBootable` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Claim_NeverRecovery` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Claim_PendingIsNotActive` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Claim_TrialsBounded` | no counterexample | no counterexample |  | PASS |
| firmware.als | `Claim_ValidSlotsAtOrAboveFloor` | no counterexample | no counterexample |  | PASS |
| firmware.als | | | | 14 commands in 66 s | |
| composition.als | `Show_AnotherValidBuild` | instance | instance |  | PASS |
| composition.als | `Show_Trace` | instance | instance |  | PASS |
| composition.als | `Claim_EveryPartIsRealized` | no counterexample | no counterexample |  | PASS |
| composition.als | `Finding_EverySubstrateElementIsAComponent` | counterexample | counterexample |  | PASS |
| composition.als | `Claim_ProfilesAreValidBuilds` | no counterexample | no counterexample |  | PASS |
| composition.als | `Claim_FeatureWords` | no counterexample | no counterexample |  | PASS |
| composition.als | `Claim_RoleIsNotAFeature` | no counterexample | no counterexample |  | PASS |
| composition.als | `Claim_PartsFollowRoleAndFeatures` | no counterexample | no counterexample |  | PASS |
| composition.als | `Finding_GoverningIsByFeature` | counterexample | counterexample |  | PASS |
| composition.als | `Claim_ProfilesMeetAsTheTableSays` | no counterexample | no counterexample |  | PASS |
| composition.als | | | | 10 commands in 14 s | |

- Show_: 15 PASS, 0 FAIL
- Claim_: 35 PASS, 0 FAIL
- Finding_: 9 PASS, 0 FAIL
- Needed_: 3 PASS, 0 FAIL

Every command gave its expected result.
