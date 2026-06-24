import os
import uuid
from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

import config
from core.analyzer import Analyzer
from core.detector import Detector
from core.parser import Parser
from core.report import ReportGenerator

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY
app.config["UPLOAD_FOLDER"] = config.UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH

for folder in (config.UPLOAD_FOLDER, config.SAMPLES_FOLDER, config.REPORTS_FOLDER):
    os.makedirs(folder, exist_ok=True)


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in config.ALLOWED_EXTENSIONS


@app.route("/")
def index():
    samples = sorted(Path(config.SAMPLES_FOLDER).glob("*.sol"))
    return render_template("index.html", samples=[s.name for s in samples])


@app.route("/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        flash("未选择文件", "warning")
        return redirect(url_for("index"))

    file = request.files["file"]
    if not file or file.filename == "":
        flash("未选择文件", "warning")
        return redirect(url_for("index"))

    if not allowed_file(file.filename):
        flash("仅支持 .sol 文件", "danger")
        return redirect(url_for("index"))

    filename = secure_filename(file.filename)
    unique_name = f"{uuid.uuid4().hex[:8]}_{filename}"
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], unique_name)
    file.save(save_path)
    return redirect(url_for("analyze", filename=unique_name))


@app.route("/analyze/<filename>")
def analyze(filename):
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if not os.path.exists(filepath):
        sample_path = os.path.join(config.SAMPLES_FOLDER, filename)
        if os.path.exists(sample_path):
            filepath = sample_path
        else:
            flash("文件不存在", "danger")
            return redirect(url_for("index"))

    try:
        parser = Parser()
        ast = parser.parse(filepath)
        analysis = Analyzer().analyze(ast, source_path=filepath)
        findings = Detector().run(analysis)
        report = ReportGenerator().build(analysis, findings, filename=filename)
        ReportGenerator().save_to_reports_dir(report, filename)
    except Exception as exc:
        flash(f"分析失败: {exc}", "danger")
        return redirect(url_for("index"))

    return render_template("result.html", report=report, filename=filename)


@app.route("/sample/<name>")
def analyze_sample(name):
    return redirect(url_for("analyze", filename=name))


@app.route("/api/report/<filename>")
def api_report(filename):
    from flask import jsonify

    report_path = Path(config.REPORTS_FOLDER) / f"{Path(filename).stem}_report.json"
    stem = Path(filename).stem
    if not report_path.exists():
        alt = list(Path(config.REPORTS_FOLDER).glob(f"*_{stem}_report.json"))
        if alt:
            report_path = alt[0]
        else:
            return jsonify({"error": "report not found"}), 404

    import json
    with open(report_path, encoding="utf-8") as f:
        return jsonify(json.load(f))


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
