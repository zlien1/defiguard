(function () {
  if (typeof chartData === "undefined") return;

  const riskColors = {
    Safe: "#198754",
    Low: "#20c997",
    Medium: "#ffc107",
    High: "#fd7e14",
    Critical: "#dc3545",
  };

  // ① 风险等级仪表盘
  const riskChart = echarts.init(document.getElementById("chart-risk"));
  riskChart.setOption({
    series: [{
      type: "gauge",
      min: 0,
      max: 100,
      detail: { formatter: "{value}", fontSize: 28 },
      data: [{ value: chartData.score, name: chartData.risk_level }],
      axisLine: {
        lineStyle: {
          width: 18,
          color: [[0.3, "#dc3545"], [0.5, "#fd7e14"], [0.7, "#ffc107"], [0.9, "#20c997"], [1, "#198754"]],
        },
      },
    }],
  });

  // ② 漏洞分布
  const sevData = chartData.severity_distribution || {};
  const sevChart = echarts.init(document.getElementById("chart-severity"));
  sevChart.setOption({
    tooltip: { trigger: "item" },
    series: [{
      type: "pie",
      radius: ["40%", "70%"],
      data: Object.entries(sevData).map(([name, value]) => ({ name, value })),
      label: { formatter: "{b}: {c}" },
    }],
  });

  // ④ Rule 命中数量
  const ruleHits = chartData.rule_hits || {};
  const ruleChart = echarts.init(document.getElementById("chart-rules"));
  ruleChart.setOption({
    tooltip: { trigger: "axis" },
    xAxis: { type: "category", data: Object.keys(ruleHits), axisLabel: { rotate: 30 } },
    yAxis: { type: "value", minInterval: 1 },
    series: [{
      type: "bar",
      data: Object.values(ruleHits),
      itemStyle: { color: "#0d6efd", borderRadius: [4, 4, 0, 0] },
    }],
  });

  // ③ 资产函数数量
  const assetChart = echarts.init(document.getElementById("chart-asset"));
  const assetCount = chartData.asset_function_count || 0;
  const totalFuncs = (chartData.call_graph && chartData.call_graph.nodes)
    ? chartData.call_graph.nodes.length
    : assetCount;
  assetChart.setOption({
    tooltip: { trigger: "item" },
    series: [{
      type: "pie",
      radius: "65%",
      data: [
        { name: "资产函数", value: assetCount },
        { name: "其他函数", value: Math.max(0, totalFuncs - assetCount) },
      ],
    }],
  });

  // ⑤ 调用关系图
  const graphData = chartData.call_graph || { nodes: [], links: [], categories: [] };
  const graphChart = echarts.init(document.getElementById("chart-graph"));
  graphChart.setOption({
    tooltip: {},
    legend: [{ data: (graphData.categories || []).map(c => c.name) }],
    series: [{
      type: "graph",
      layout: "force",
      roam: true,
      label: { show: true, position: "right", fontSize: 10 },
      force: { repulsion: 200, edgeLength: 80 },
      categories: graphData.categories || [],
      data: graphData.nodes || [],
      links: graphData.links || [],
    }],
  });

  window.addEventListener("resize", () => {
    [riskChart, sevChart, ruleChart, assetChart, graphChart].forEach(c => c.resize());
  });
})();
