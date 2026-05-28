import {
    LineChart,
    Line,
    XAxis,
    YAxis,
    Tooltip,
    ResponsiveContainer
  } from "recharts";
  
  function ScoreGraph({ data }) {
    return (
      <div className="bg-white p-6 rounded-xl shadow">
        <h2 className="font-bold mb-4">Safety Score 추이</h2>
  
        <ResponsiveContainer width="100%" height={200}>
          <LineChart data={data}>
            <XAxis dataKey="month" />
            <YAxis />
            <Tooltip />
            <Line
              type="monotone"
              dataKey="score"
              stroke="#4a8c6a"
              strokeWidth={3}
            />
          </LineChart>
        </ResponsiveContainer>
      </div>
    );
  }
  
  export default ScoreGraph;