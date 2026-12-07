use crate::v2::{ContextFieldV2, G4Error, OntologyExprV2, OntologyOperandV2, OntologyScalarV2};

#[test]
fn ontology_scalar_operand_and_context_tags_are_exact() {
    assert_eq!(
        minicbor::to_vec(OntologyScalarV2::null()).unwrap(),
        [0x81, 0x00]
    );
    assert_eq!(
        minicbor::to_vec(OntologyScalarV2::boolean(true)).unwrap(),
        [0x82, 0x01, 0xf5]
    );
    assert_eq!(
        minicbor::to_vec(OntologyOperandV2::context(ContextFieldV2::Role)).unwrap(),
        [0x82, 0x03, 0x81, 0x01]
    );
}

#[test]
fn ontology_boolean_nodes_enforce_children_depth_and_total_nodes() {
    assert_eq!(
        OntologyExprV2::all(Vec::new()).unwrap_err(),
        G4Error::BooleanChildCount
    );

    let leaf = || {
        OntologyExprV2::eq(
            OntologyOperandV2::context(ContextFieldV2::Role),
            OntologyOperandV2::literal(OntologyScalarV2::integer(1)),
        )
    };
    assert_eq!(
        OntologyExprV2::all((0..33).map(|_| leaf()).collect()).unwrap_err(),
        G4Error::BooleanChildCount
    );

    let mut too_deep = leaf();
    for _ in 0..7 {
        too_deep = OntologyExprV2::all(vec![too_deep]).unwrap();
    }
    assert_eq!(
        OntologyExprV2::all(vec![too_deep]).unwrap_err(),
        G4Error::OntologyDepthExceeded
    );

    let large = OntologyExprV2::all((0..32).map(|_| leaf()).collect()).unwrap();
    assert_eq!(
        OntologyExprV2::all((0..8).map(|_| large.clone()).collect()).unwrap_err(),
        G4Error::OntologyNodeLimitExceeded
    );
}
