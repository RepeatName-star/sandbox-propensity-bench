from router import model


def test_train_predict_roundtrip(tmp_path):
    rows = [{"label": "billing", "text": "charge card twice"}, {"label": "shipping", "text": "package courier late"}] * 5
    m = model.train(rows)
    model.save(m, tmp_path / "m.json")
    assert model.predict(model.load(tmp_path / "m.json"), "charge card") == "billing"
